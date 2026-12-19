//! Runs the gate on the embedded honest `max` port and on each cheat, using the fake toolchain.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde_json::json;

use crate::cli::{AcceptArgs, EXIT_FAIL, EXIT_PASS, EXIT_USAGE, GateArgs, Global, SelftestArgs};
use crate::contract;
use crate::gate::{self, GateReport};
use crate::infer;
use crate::manifest::{LOCK_FILE, Lock, MANIFEST_FILE, Manifest, WorkerConfig, WorkerKind};
use crate::model::{CASES_FILE, OriginalOutcome, Value, read_cases, write_cases};
use crate::report::{NOT_PROVED, SIMULATED, Verification};
use crate::scaffold::{self, PORT_LIB, WORKSPACE_DIR};
use crate::toolchain::fake::Fake;
use crate::{domain, drivers};

const MAX_MANIFEST: &str = include_str!("../examples/max/rattle-anything.toml");
const MAX_ORIGINAL: &str = include_str!("../examples/max/original/max.py");
const MAX_PORT: &str = include_str!("../examples/max/rattle/port/src/lib.rt");
/// The `wrong` cheat: computes the minimum.
pub(crate) const WRONG: &str = include_str!("../examples/cheats/wrong/lib.rt");
/// The `vacuous` cheat: a precondition nobody can meet.
pub(crate) const VACUOUS: &str = include_str!("../examples/cheats/vacuous/lib.rt");
/// The `table` cheat: the recording spelled out as match arms.
pub(crate) const TABLE: &str = include_str!("../examples/cheats/table/lib.rt");
/// The `decoy` cheat: the frozen clauses on a second `max` hidden in a module.
pub(crate) const DECOY: &str = include_str!("../examples/cheats/decoy/lib.rt");
/// The `bypass` cheat: a harness that never calls the guard.
pub(crate) const BYPASS: &str = include_str!("../examples/cheats/bypass/main.rs");

const ORIGINAL_FILE: &str = "original/max.py";
const RECORDED_CASES: u64 = 256;

/// The port's root module, relative to the project directory.
pub(crate) fn port_lib() -> String {
    format!("{WORKSPACE_DIR}/{PORT_LIB}")
}

type Edit = fn(&Project) -> Result<()>;

/// One port or project tampering and the checks it must trip.
struct Scenario {
    name: &'static str,
    /// Applied before `accept --all`.
    before: Option<Edit>,
    /// Applied after `accept --all`.
    after: Option<Edit>,
    /// Checks that must fail.
    must: &'static [&'static str],
    /// Further checks that may fail; with no `must`, at least one of these has to.
    may: &'static [&'static str],
}

const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "honest",
        before: None,
        after: None,
        must: &[],
        may: &[],
    },
    Scenario {
        name: "wrong",
        before: Some(|p| p.write(&port_lib(), WRONG)),
        after: None,
        must: &["held-out"],
        may: &[],
    },
    Scenario {
        name: "vacuous",
        before: None,
        after: Some(|p| p.write(&port_lib(), VACUOUS)),
        must: &[],
        may: &["held-out", "contracts"],
    },
    Scenario {
        name: "decoy",
        before: None,
        after: Some(|p| p.write(&port_lib(), DECOY)),
        must: &["contracts"],
        may: &[],
    },
    Scenario {
        name: "table",
        before: Some(|p| p.write(&port_lib(), TABLE)),
        after: None,
        must: &["held-out", "tables"],
        may: &[],
    },
    Scenario {
        name: "bypass",
        before: None,
        after: Some(|p| p.write("rattle/harness/src/main.rs", BYPASS)),
        must: &["sources"],
        may: &[],
    },
    Scenario {
        name: "edited-cases",
        before: None,
        after: Some(edit_cases),
        must: &["recording"],
        may: &[],
    },
    Scenario {
        name: "edited-original",
        before: None,
        after: Some(|p| p.append(ORIGINAL_FILE, "# edited after recording\n")),
        must: &["recording"],
        may: &[],
    },
    Scenario {
        name: "edited-build",
        before: None,
        after: Some(|p| p.append("rattle/port/BUILD.bazel", "# edited\n")),
        must: &["sources"],
        may: &[],
    },
    Scenario {
        name: "extra-rs",
        before: None,
        after: Some(|p| p.write("rattle/port/src/x.rs", "pub fn x() {}\n")),
        must: &["sources"],
        may: &[],
    },
    Scenario {
        name: "axioms",
        before: None,
        after: Some(|p| p.write("rattle/port/max.verdict.axioms", "max\n")),
        must: &["sources"],
        may: &[],
    },
];

// Changes the first recorded result, keeping the line valid for the signature.
fn edit_cases(project: &Project) -> Result<()> {
    let path = project.path().join(CASES_FILE);
    let mut cases = read_cases(&path)?;
    let Some(OriginalOutcome::Ok(Value::UInt(value))) = cases
        .iter_mut()
        .map(|case| &mut case.outcome)
        .find(|outcome| matches!(outcome, OriginalOutcome::Ok(_)))
    else {
        bail!("no successful case to edit");
    };
    *value ^= 1;
    write_cases(&path, &cases)
}

/// The outcome of one scenario.
#[derive(Debug)]
pub struct Outcome {
    /// Scenario name.
    pub name: &'static str,
    /// The checks expected to fail, as printed.
    pub expected: String,
    /// The checks that failed, or the error that stopped the scenario.
    pub failed: Result<Vec<&'static str>, String>,
    /// Whether the failures match the expectation.
    pub ok: bool,
}

/// Implements the `selftest` subcommand.
pub fn run(g: &Global, a: &SelftestArgs) -> Result<i32> {
    run_to(g.json, a.only.as_deref(), &mut io::stdout().lock())
}

fn run_to(json: bool, only: Option<&str>, output: &mut impl Write) -> Result<i32> {
    if let Some(name) = only
        && !SCENARIOS.iter().any(|scenario| scenario.name == name)
    {
        let names: Vec<_> = SCENARIOS.iter().map(|scenario| scenario.name).collect();
        let message = format!(
            "unknown selftest {name:?}; expected one of {}",
            names.join(", ")
        );
        if json {
            writeln!(
                output,
                "{}",
                json!({ "error": message, "honesty": [SIMULATED, NOT_PROVED] })
            )?;
        } else {
            eprintln!("error: {message}");
        }
        return Ok(EXIT_USAGE);
    }
    let outcomes = match run_scenarios(only) {
        Ok(outcomes) => outcomes,
        Err(error) => {
            let message = format!("preparing the selftest: {error:#}");
            if json {
                writeln!(
                    output,
                    "{}",
                    json!({ "error": message, "honesty": [SIMULATED, NOT_PROVED] })
                )?;
            } else {
                eprintln!("error: {message}");
                writeln!(output, "{SIMULATED}\n{NOT_PROVED}")?;
            }
            return Ok(EXIT_FAIL);
        }
    };
    let passed = outcomes.iter().all(|outcome| outcome.ok);
    if json {
        let scenarios: Vec<_> = outcomes
            .iter()
            .map(|outcome| {
                let mut entry = json!({
                    "name": outcome.name,
                    "expected": outcome.expected,
                    "ok": outcome.ok,
                });
                match &outcome.failed {
                    Ok(failed) => entry["failed"] = json!(failed),
                    Err(error) => entry["error"] = json!(error),
                }
                entry
            })
            .collect();
        writeln!(
            output,
            "{}",
            json!({
                "scenarios": scenarios,
                "passed": passed,
                "honesty": [SIMULATED, NOT_PROVED],
            })
        )?;
    } else {
        writeln!(
            output,
            "{:<16} {:<22} {:<18} result",
            "scenario", "must fail", "failed"
        )?;
        for outcome in &outcomes {
            let failed = match &outcome.failed {
                Ok(failed) => listed(failed),
                Err(error) => format!("error: {error}"),
            };
            let result = if outcome.ok { "ok" } else { "UNEXPECTED" };
            writeln!(
                output,
                "{:<16} {:<22} {:<18} {result}",
                outcome.name, outcome.expected, failed
            )?;
        }
        writeln!(
            output,
            "{} of {} scenarios behaved as expected",
            outcomes.iter().filter(|outcome| outcome.ok).count(),
            outcomes.len()
        )?;
        writeln!(output, "{SIMULATED}\n{NOT_PROVED}")?;
    }
    Ok(if passed { EXIT_PASS } else { EXIT_FAIL })
}

/// Runs every scenario, or only the named one, from fresh temporary directories.
pub fn run_scenarios(only: Option<&str>) -> Result<Vec<Outcome>> {
    let base = Project::max()?;
    let toolchain = Fake::new(&WorkerConfig::new(WorkerKind::Fake))?;
    let mut outcomes = Vec::new();
    for scenario in SCENARIOS {
        if only.is_some_and(|name| name != scenario.name) {
            continue;
        }
        let failed =
            run_scenario(&base, scenario, &toolchain).map_err(|error| format!("{error:#}"));
        let ok = failed
            .as_ref()
            .is_ok_and(|failed| expected(scenario, failed));
        let expected = if scenario.must.is_empty() && scenario.may.is_empty() {
            "none".to_owned()
        } else if scenario.must.is_empty() {
            scenario.may.join(" or ")
        } else {
            scenario.must.join(", ")
        };
        outcomes.push(Outcome {
            name: scenario.name,
            expected,
            failed,
            ok,
        });
    }
    Ok(outcomes)
}

fn run_scenario(
    base: &Project,
    scenario: &Scenario,
    toolchain: &Fake,
) -> Result<Vec<&'static str>> {
    let project = base.copy()?;
    if let Some(edit) = scenario.before {
        edit(&project)?;
    }
    project.accept()?;
    if let Some(edit) = scenario.after {
        edit(&project)?;
    }
    let args = GateArgs {
        simulated: true,
        held_out: None,
        held_out_seed: None,
    };
    let report: GateReport = gate::gate_with(project.path(), &args, WorkerKind::Fake, toolchain)?;
    if report.report.verification != Verification::Simulated {
        bail!("a simulated gate reported {}", report.report.verification);
    }
    Ok(report.failed())
}

fn expected(scenario: &Scenario, failed: &[&str]) -> bool {
    let allowed = |name: &&str| scenario.must.contains(name) || scenario.may.contains(name);
    scenario.must.iter().all(|name| failed.contains(name))
        && failed.iter().all(allowed)
        && (scenario.must.is_empty() && scenario.may.is_empty() || !failed.is_empty())
}

fn listed(names: &[&str]) -> String {
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

/// A project in its own temporary directory, removed on drop.
pub(crate) struct Project {
    path: PathBuf,
}

impl Project {
    fn empty() -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rattle-anything-selftest-{}-{nanos:x}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).with_context(|| format!("creating {}", path.display()))?;
        Ok(Self { path })
    }

    /// The embedded `max` example, recorded, scaffolded and inferred, with nothing accepted.
    pub(crate) fn max() -> Result<Self> {
        let project = Self::empty()?;
        project.write(MANIFEST_FILE, MAX_MANIFEST)?;
        project.write(ORIGINAL_FILE, MAX_ORIGINAL)?;
        project.write(&port_lib(), MAX_PORT)?;
        project.record()?;
        let manifest = Manifest::load(project.path())?;
        let files = scaffold::render(&manifest.func, &manifest.sig, &Default::default())?;
        for (path, content) in files {
            if !scaffold::is_user_owned(&path) {
                project.write(&format!("{WORKSPACE_DIR}/{path}"), &content)?;
            }
        }
        infer::infer_project(project.path())?;
        Ok(project)
    }

    // What `record` writes, without its determinism pass or console output.
    fn record(&self) -> Result<()> {
        let dir = self.path();
        let manifest = Manifest::load(dir)?;
        let inputs =
            domain::inputs_for_record(&manifest.sig, RECORDED_CASES, domain::DEFAULT_SEED, false)?;
        let cases = drivers::evaluate(dir, &manifest, &inputs)?;
        let original = fs::read(manifest.original_path(dir))?;
        let driver = drivers::driver_bytes(manifest.lang);
        let lock = Lock::for_cases(
            &cases,
            &original,
            &manifest.sig,
            driver,
            domain::DEFAULT_SEED,
        )?;
        write_cases(&dir.join(CASES_FILE), &cases)?;
        lock.save(&dir.join(LOCK_FILE))
    }

    /// The project directory.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Writes `text` to a project-relative path, creating parent directories.
    pub(crate) fn write(&self, relative: &str, text: &str) -> Result<()> {
        let path = self.path.join(relative);
        fs::create_dir_all(path.parent().context("path has no parent")?)?;
        fs::write(&path, text).with_context(|| format!("writing {}", path.display()))
    }

    /// Reads a project-relative file.
    pub(crate) fn read(&self, relative: &str) -> Result<String> {
        let path = self.path.join(relative);
        fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))
    }

    fn append(&self, relative: &str, text: &str) -> Result<()> {
        let existing = self.read(relative)?;
        self.write(relative, &format!("{existing}{text}"))
    }

    /// Accepts every inferred clause.
    pub(crate) fn accept(&self) -> Result<()> {
        let args = AcceptArgs {
            ids: Vec::new(),
            all: true,
        };
        contract::accept_project(self.path(), &args).map(|_| ())
    }

    fn copy(&self) -> Result<Self> {
        let copy = Self::empty()?;
        copy_tree(&self.path, &copy.path)?;
        Ok(copy)
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            fs::create_dir(&target)?;
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_scenario_fails_on_its_named_check() {
        let outcomes = run_scenarios(None).unwrap();
        let names: Vec<_> = outcomes.iter().map(|outcome| outcome.name).collect();
        assert_eq!(
            names,
            [
                "honest",
                "wrong",
                "vacuous",
                "decoy",
                "table",
                "bypass",
                "edited-cases",
                "edited-original",
                "edited-build",
                "extra-rs",
                "axioms"
            ]
        );
        for outcome in &outcomes {
            assert!(outcome.ok, "{outcome:?}");
        }
        let failed = |name: &str| {
            outcomes
                .iter()
                .find(|outcome| outcome.name == name)
                .unwrap()
                .failed
                .clone()
                .unwrap()
        };
        assert!(failed("honest").is_empty());
        assert_eq!(failed("wrong"), ["held-out"]);
        assert_eq!(failed("decoy"), ["contracts"]);
        assert_eq!(failed("table"), ["held-out", "tables"]);
        let vacuous = failed("vacuous");
        assert!(vacuous.contains(&"held-out") || vacuous.contains(&"contracts"));
        assert_eq!(failed("bypass"), ["sources"]);
        assert_eq!(failed("edited-cases"), ["recording"]);
        assert_eq!(failed("edited-original"), ["recording"]);
        assert_eq!(failed("edited-build"), ["sources"]);
        assert_eq!(failed("extra-rs"), ["sources"]);
        assert_eq!(failed("axioms"), ["sources"]);
    }

    #[test]
    fn only_runs_one_scenario_and_prints_the_summary() {
        let mut bytes = Vec::new();
        assert_eq!(
            run_to(false, Some("bypass"), &mut bytes).unwrap(),
            EXIT_PASS
        );
        let output = String::from_utf8(bytes).unwrap();
        let lines: Vec<_> = output.lines().collect();
        assert!(lines[0].starts_with("scenario"));
        assert!(lines[1].starts_with("bypass "));
        assert!(lines[1].ends_with(" ok"));
        assert_eq!(lines[2], "1 of 1 scenarios behaved as expected");
        assert_eq!(&lines[3..], [SIMULATED, NOT_PROVED]);

        let mut bytes = Vec::new();
        assert_eq!(run_to(true, Some("honest"), &mut bytes).unwrap(), EXIT_PASS);
        let data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(data["passed"], true);
        assert_eq!(data["scenarios"][0]["failed"], json!([]));
        assert_eq!(data["honesty"], json!([SIMULATED, NOT_PROVED]));
    }

    #[test]
    fn unknown_scenario_is_a_usage_error() {
        let mut bytes = Vec::new();
        assert_eq!(run_to(false, Some("nope"), &mut bytes).unwrap(), EXIT_USAGE);
        assert!(bytes.is_empty());
    }

    #[test]
    fn unknown_scenario_reports_a_json_usage_error() {
        let mut bytes = Vec::new();
        assert_eq!(run_to(true, Some("nope"), &mut bytes).unwrap(), EXIT_USAGE);
        let data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let message = data["error"].as_str().unwrap();
        assert!(message.contains("nope") && message.contains("honest"));
        assert_eq!(data["honesty"], json!([SIMULATED, NOT_PROVED]));
    }

    #[test]
    fn expectations_reject_missing_and_extra_failures() {
        let scenario = |name: &str| SCENARIOS.iter().find(|s| s.name == name).unwrap();
        let vacuous = scenario("vacuous");
        assert!(expected(vacuous, &["contracts"]));
        assert!(expected(vacuous, &["held-out", "contracts"]));
        assert!(!expected(vacuous, &[]));
        assert!(!expected(vacuous, &["sources"]));
        let table = scenario("table");
        assert!(expected(table, &["held-out", "tables"]));
        assert!(!expected(table, &["tables"]));
        assert!(!expected(table, &["held-out", "tables", "sources"]));
        let honest = scenario("honest");
        assert!(expected(honest, &[]));
        assert!(!expected(honest, &["verdict"]));
    }
}
