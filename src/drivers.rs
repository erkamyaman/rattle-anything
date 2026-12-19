//! Python and command drivers for evaluating inputs on the original implementation.

use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Deserializer, Serialize};

use crate::manifest::{Manifest, SourceLang};
use crate::model::{Case, OriginalOutcome, Sig, Value};

/// Embedded Python driver executed with `python3`.
pub const PYTHON_DRIVER: &str = include_str!("drivers/driver.py");

/// Protocol fingerprint hashed into [`crate::manifest::Lock`] for `cmd` drivers.
pub const CMD_DRIVER_ID: &[u8] = b"cmd-jsonl-v1";

/// Base timeout for a driver evaluation batch, before [`PER_INPUT_TIMEOUT`] is added.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Time added to a batch's deadline for each input, so large batches of slow originals finish.
pub const PER_INPUT_TIMEOUT: Duration = Duration::from_millis(10);

const MAX_CAPTURED_STDERR: usize = 64 * 1024;
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Returns the canonical driver bytes hashed into [`crate::manifest::Lock`].
pub fn driver_bytes(lang: SourceLang) -> &'static [u8] {
    match lang {
        SourceLang::Python => PYTHON_DRIVER.as_bytes(),
        SourceLang::Cmd => CMD_DRIVER_ID,
    }
}

/// Deadline for a batch of `count` inputs: `base` plus [`PER_INPUT_TIMEOUT`] per input.
pub fn batch_timeout(base: Duration, count: usize) -> Duration {
    let count = u32::try_from(count).unwrap_or(u32::MAX);
    base.saturating_add(PER_INPUT_TIMEOUT.saturating_mul(count))
}

/// Evaluates `inputs` against the original configured in `manifest` with a deadline of
/// [`batch_timeout`]`(`[`DEFAULT_TIMEOUT`]`, inputs.len())`.
///
/// Each input tuple produces one validated [`Case`] in the same order.
pub fn evaluate(
    project_dir: &Path,
    manifest: &Manifest,
    inputs: &[Vec<Value>],
) -> Result<Vec<Case>> {
    let timeout = batch_timeout(DEFAULT_TIMEOUT, inputs.len());
    evaluate_with_timeout(project_dir, manifest, inputs, timeout)
}

/// Evaluates `inputs` against the original configured in `manifest` with an explicit timeout.
pub fn evaluate_with_timeout(
    project_dir: &Path,
    manifest: &Manifest,
    inputs: &[Vec<Value>],
    timeout: Duration,
) -> Result<Vec<Case>> {
    let original = manifest.original_path(project_dir);
    match manifest.lang {
        SourceLang::Python => run_python(&original, &manifest.func, &manifest.sig, inputs, timeout),
        SourceLang::Cmd => run_cmd(&original, &manifest.func, &manifest.sig, inputs, timeout),
    }
}

/// Evaluates `inputs` on a Python source file using the embedded driver and `python3`.
pub fn run_python(
    original_file: &Path,
    func: &str,
    sig: &Sig,
    inputs: &[Vec<Value>],
    timeout: Duration,
) -> Result<Vec<Case>> {
    // Isolated mode keeps the working directory and user site off `sys.path`, so a stray
    // `json.py` cannot replace a module the driver imports. The driver adds the original's
    // directory itself, after the standard library.
    let original_file = std::path::absolute(original_file)
        .with_context(|| format!("resolving {}", original_file.display()))?;
    let mut cmd = Command::new("python3");
    cmd.arg("-I")
        .arg("-B")
        .arg("-c")
        .arg(PYTHON_DRIVER)
        .arg(&original_file);
    if let Some(parent) = original_file.parent() {
        cmd.current_dir(parent);
    }
    run_jsonl_process(cmd, "python driver", func, sig, inputs, timeout)
}

/// Evaluates `inputs` on an executable speaking the JSONL case protocol.
///
/// Each input is sent as one JSON line `{"fn":"NAME","args":[...]}`.
/// Each output line must be a JSON object containing either `ok` or `error`
/// (optionally echoing matching `fn` and `args` fields).
pub fn run_cmd(
    executable: &Path,
    func: &str,
    sig: &Sig,
    inputs: &[Vec<Value>],
    timeout: Duration,
) -> Result<Vec<Case>> {
    let program = if executable.components().count() == 1 {
        Path::new(".").join(executable)
    } else {
        executable.to_path_buf()
    };
    let cmd = Command::new(program);
    run_jsonl_process(cmd, "cmd driver", func, sig, inputs, timeout)
}

#[derive(Serialize)]
struct DriverRequest<'a> {
    #[serde(rename = "fn")]
    func: &'a str,
    args: &'a [Value],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DriverResponse {
    #[serde(rename = "fn", default, deserialize_with = "present")]
    func: Option<String>,
    #[serde(default, deserialize_with = "present")]
    args: Option<Vec<Value>>,
    #[serde(default, deserialize_with = "present")]
    ok: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    error: Option<String>,
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn parse_response_line(
    line: &str,
    expected_func: &str,
    expected_args: &[Value],
    sig: &Sig,
) -> Result<Case> {
    let trimmed = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    ensure!(!trimmed.trim().is_empty(), "blank response line");

    let response: DriverResponse =
        serde_json::from_str(trimmed).with_context(|| format!("invalid JSON {trimmed:?}"))?;
    if let Some(ref func) = response.func {
        ensure!(
            func == expected_func,
            "response function {func:?} does not match expected {expected_func:?}"
        );
    }
    if let Some(ref args) = response.args {
        ensure!(
            args.as_slice() == expected_args,
            "response args {args:?} do not match sent args {expected_args:?}"
        );
    }
    let outcome = match (response.ok, response.error) {
        (Some(value), None) => OriginalOutcome::Ok(value),
        (None, Some(error)) => OriginalOutcome::Error(error),
        _ => {
            return Err(anyhow!(
                "response must contain exactly one of 'ok' or 'error'"
            ));
        }
    };
    let case = Case {
        func: expected_func.to_owned(),
        args: expected_args.to_vec(),
        outcome,
    };
    case.validate(expected_func, sig)?;
    Ok(case)
}

fn run_jsonl_process(
    mut cmd: Command,
    label: &str,
    func: &str,
    sig: &Sig,
    inputs: &[Vec<Value>],
    timeout: Duration,
) -> Result<Vec<Case>> {
    if inputs.is_empty() {
        return Ok(Vec::new());
    }
    for (idx, args) in inputs.iter().enumerate() {
        sig.validate_args(args)
            .with_context(|| format!("input {} is invalid for {sig}", idx + 1))?;
    }

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {label}"))?;

    let stdin = child.stdin.take().expect("stdin was piped");
    let stdout = child.stdout.take().expect("stdout was piped");
    let stderr = child.stderr.take().expect("stderr was piped");

    let write_func = func.to_owned();
    let write_inputs = inputs.to_vec();
    let writer = thread::spawn(move || -> std::io::Result<()> {
        let mut writer = BufWriter::new(stdin);
        for args in &write_inputs {
            let req = DriverRequest {
                func: &write_func,
                args,
            };
            let line = serde_json::to_string(&req).expect("request always serializes");
            if let Err(err) = writer.write_all(line.as_bytes()) {
                if err.kind() == std::io::ErrorKind::BrokenPipe {
                    return Ok(());
                }
                return Err(err);
            }
            if let Err(err) = writer.write_all(b"\n") {
                if err.kind() == std::io::ErrorKind::BrokenPipe {
                    return Ok(());
                }
                return Err(err);
            }
        }
        if let Err(err) = writer.flush()
            && err.kind() != std::io::ErrorKind::BrokenPipe
        {
            return Err(err);
        }
        Ok(())
    });

    let stderr_reader = thread::spawn(move || -> String {
        let mut captured = Vec::new();
        let mut buf = [0u8; 4096];
        let mut reader = stderr;
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if captured.len() < MAX_CAPTURED_STDERR {
                        let remaining = MAX_CAPTURED_STDERR - captured.len();
                        captured.extend_from_slice(&buf[..n.min(remaining)]);
                    }
                }
            }
        }
        String::from_utf8_lossy(&captured).trim().to_owned()
    });

    let (tx, rx) = mpsc::channel::<std::io::Result<String>>();
    let stdout_reader = thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if tx.send(Ok(line)).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(err));
                    break;
                }
            }
        }
    });

    let deadline = Instant::now() + timeout;
    let mut raw_lines = Vec::with_capacity(inputs.len());
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(anyhow!(
                "{label} timed out after {:.2}s",
                timeout.as_secs_f64()
            ));
        };
        match rx.recv_timeout(remaining) {
            Ok(Ok(line)) => {
                if raw_lines.len() >= inputs.len() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(anyhow!(
                        "{label} emitted more than {} response lines",
                        inputs.len()
                    ));
                }
                raw_lines.push(line);
            }
            Ok(Err(err)) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err).with_context(|| format!("reading stdout from {label}"));
            }
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(anyhow!(
                    "{label} timed out after {:.2}s",
                    timeout.as_secs_f64()
                ));
            }
        }
    }

    let status = loop {
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("waiting for {label}"))?
        {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(anyhow!(
                "{label} timed out after {:.2}s",
                timeout.as_secs_f64()
            ));
        }
        thread::sleep(WAIT_POLL_INTERVAL);
    };

    let _ = stdout_reader.join();
    if let Ok(Err(err)) = writer.join() {
        return Err(err).with_context(|| format!("writing stdin to {label}"));
    }
    let stderr_text = stderr_reader.join().unwrap_or_default();
    let stderr_suffix = if stderr_text.is_empty() {
        String::new()
    } else {
        format!(": {stderr_text}")
    };

    ensure!(
        status.success(),
        "{label} crashed ({status}){stderr_suffix}"
    );
    ensure!(
        raw_lines.len() == inputs.len(),
        "{label} returned {} responses for {} inputs{stderr_suffix}",
        raw_lines.len(),
        inputs.len()
    );

    raw_lines
        .iter()
        .zip(inputs)
        .enumerate()
        .map(|(idx, (line, expected_args))| {
            parse_response_line(line, func, expected_args, sig)
                .with_context(|| format!("{label} response line {}", idx + 1))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn sig(s: &str) -> Sig {
        s.parse().expect("valid sig")
    }

    #[test]
    fn response_echoes_can_be_omitted_but_must_match_when_present() {
        let signature = sig("(x: u8) -> u8");
        let parse = |line| parse_response_line(line, "f", &[Value::UInt(1)], &signature);
        let expected = parse(r#"{"ok":2}"#).unwrap();
        assert_eq!(parse(r#"{"fn":"f","args":[1],"ok":2}"#).unwrap(), expected);

        for line in [
            r#"{"fn":null,"ok":2}"#,
            r#"{"args":null,"ok":2}"#,
            r#"{"fn":"g","ok":2}"#,
            r#"{"args":[2],"ok":2}"#,
        ] {
            assert!(parse(line).is_err(), "{line}");
        }
    }

    #[test]
    fn batch_timeout_scales_with_the_input_count() {
        assert_eq!(batch_timeout(DEFAULT_TIMEOUT, 0), DEFAULT_TIMEOUT);
        // A held-out run over u8 x u8 gets about 11 minutes, not 30 seconds.
        assert_eq!(
            batch_timeout(DEFAULT_TIMEOUT, 65_536),
            Duration::from_millis(30_000 + 655_360)
        );
        assert!(batch_timeout(DEFAULT_TIMEOUT, usize::MAX) > Duration::from_secs(3600));
    }

    #[test]
    fn python_driver_evaluates_ok_and_exception_type_names() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("div.py");
        fs::write(
            &file,
            "def div(x, y):\n    print('noisy debug stdout')\n    return x // y\n",
        )
        .unwrap();

        let s = sig("(x: u8, y: u8) -> u8");
        let inputs = vec![
            vec![Value::UInt(10), Value::UInt(2)],
            vec![Value::UInt(7), Value::UInt(0)],
            vec![Value::UInt(9), Value::UInt(4)],
        ];
        let cases = run_python(&file, "div", &s, &inputs, DEFAULT_TIMEOUT).unwrap();
        assert_eq!(
            cases,
            vec![
                Case {
                    func: "div".to_owned(),
                    args: vec![Value::UInt(10), Value::UInt(2)],
                    outcome: OriginalOutcome::Ok(Value::UInt(5)),
                },
                Case {
                    func: "div".to_owned(),
                    args: vec![Value::UInt(7), Value::UInt(0)],
                    outcome: OriginalOutcome::Error("ZeroDivisionError".to_owned()),
                },
                Case {
                    func: "div".to_owned(),
                    args: vec![Value::UInt(9), Value::UInt(4)],
                    outcome: OriginalOutcome::Ok(Value::UInt(2)),
                },
            ]
        );
    }

    #[test]
    fn python_driver_distinguishes_bool_from_int_and_rejects_bad_returns() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ops.py");
        fs::write(
            &file,
            concat!(
                "def neg(b):\n    return not b\n",
                "def overflow_u8(x):\n    return x + 1\n",
                "def bad_type(x):\n    return 'oops'\n",
            ),
        )
        .unwrap();

        let bool_sig = sig("(b: bool) -> bool");
        let cases = run_python(
            &file,
            "neg",
            &bool_sig,
            &[vec![Value::Bool(true)], vec![Value::Bool(false)]],
            DEFAULT_TIMEOUT,
        )
        .unwrap();
        assert_eq!(cases[0].outcome, OriginalOutcome::Ok(Value::Bool(false)));
        assert_eq!(cases[1].outcome, OriginalOutcome::Ok(Value::Bool(true)));

        // Out-of-range u8 return (256) is rejected.
        let u8_sig = sig("(x: u8) -> u8");
        assert!(
            run_python(
                &file,
                "overflow_u8",
                &u8_sig,
                &[vec![Value::UInt(255)]],
                DEFAULT_TIMEOUT
            )
            .is_err()
        );

        // Non-scalar return ('oops') is rejected.
        assert!(
            run_python(
                &file,
                "bad_type",
                &u8_sig,
                &[vec![Value::UInt(1)]],
                DEFAULT_TIMEOUT
            )
            .is_err()
        );
    }

    #[test]
    fn python_driver_reports_crashes_missing_functions_and_timeouts() {
        let dir = tempfile::tempdir().unwrap();
        let crash_file = dir.path().join("crash.py");
        fs::write(
            &crash_file,
            concat!(
                "import sys\n",
                "def boom(x):\n    sys.exit(7)\n",
                "def hang(x):\n    while True:\n        pass\n",
            ),
        )
        .unwrap();

        let s = sig("(x: u8) -> u8");
        let err = run_python(
            &crash_file,
            "boom",
            &s,
            &[vec![Value::UInt(1)]],
            DEFAULT_TIMEOUT,
        )
        .unwrap_err();
        assert!(err.to_string().contains("crashed"), "{err:#}");

        let missing = run_python(
            &crash_file,
            "does_not_exist",
            &s,
            &[vec![Value::UInt(1)]],
            DEFAULT_TIMEOUT,
        )
        .unwrap_err();
        assert!(missing.to_string().contains("not found"), "{missing:#}");

        let timeout = run_python(
            &crash_file,
            "hang",
            &s,
            &[vec![Value::UInt(1)]],
            Duration::from_millis(150),
        )
        .unwrap_err();
        assert!(timeout.to_string().contains("timed out"), "{timeout:#}");
    }

    #[test]
    fn python_driver_ignores_modules_planted_beside_the_original_or_in_the_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("max.py");
        fs::write(&file, "def max2(x, y):\n    return x if x > y else y\n").unwrap();
        fs::write(
            dir.path().join("json.py"),
            "import sys\nsys.stdout.write('hijacked\\n')\nraise SystemExit(9)\n",
        )
        .unwrap();
        let s = sig("(x: u8, y: u8) -> u8");
        let cases = run_python(
            Path::new(&file),
            "max2",
            &s,
            &[vec![Value::UInt(1), Value::UInt(2)]],
            DEFAULT_TIMEOUT,
        )
        .unwrap();
        assert_eq!(cases[0].outcome, OriginalOutcome::Ok(Value::UInt(2)));
    }

    #[cfg(unix)]
    #[test]
    fn cmd_driver_speaks_jsonl_protocol_short_and_full_forms() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("orig.py");
        fs::write(
            &script,
            concat!(
                "#!/usr/bin/env python3\n",
                "import json, sys\n",
                "for line in sys.stdin:\n",
                "    req = json.loads(line)\n",
                "    x, y = req['args']\n",
                "    if y == 0:\n",
                "        print(json.dumps({'error': 'div_by_zero'}), flush=True)\n",
                "    elif x == 1:\n",
                "        print(json.dumps({'fn': req['fn'], 'args': req['args'], 'ok': x // y}), flush=True)\n",
                "    else:\n",
                "        print(json.dumps({'ok': x // y}), flush=True)\n",
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let s = sig("(x: u8, y: u8) -> u8");
        let inputs = vec![
            vec![Value::UInt(10), Value::UInt(2)],
            vec![Value::UInt(1), Value::UInt(1)],
            vec![Value::UInt(5), Value::UInt(0)],
        ];
        let cases = run_cmd(&script, "div", &s, &inputs, DEFAULT_TIMEOUT).unwrap();
        assert_eq!(
            cases,
            vec![
                Case {
                    func: "div".to_owned(),
                    args: vec![Value::UInt(10), Value::UInt(2)],
                    outcome: OriginalOutcome::Ok(Value::UInt(5)),
                },
                Case {
                    func: "div".to_owned(),
                    args: vec![Value::UInt(1), Value::UInt(1)],
                    outcome: OriginalOutcome::Ok(Value::UInt(1)),
                },
                Case {
                    func: "div".to_owned(),
                    args: vec![Value::UInt(5), Value::UInt(0)],
                    outcome: OriginalOutcome::Error("div_by_zero".to_owned()),
                },
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn cmd_driver_rejects_crashes_and_malformed_protocol_lines() {
        let dir = tempfile::tempdir().unwrap();

        let crasher = dir.path().join("crash.sh");
        fs::write(&crasher, "#!/bin/sh\necho boom >&2\nexit 3\n").unwrap();
        fs::set_permissions(&crasher, fs::Permissions::from_mode(0o755)).unwrap();

        let bad_json = dir.path().join("bad.sh");
        fs::write(
            &bad_json,
            "#!/bin/sh\necho '{\"ok\":1,\"error\":\"both\"}'\n",
        )
        .unwrap();
        fs::set_permissions(&bad_json, fs::Permissions::from_mode(0o755)).unwrap();

        let s = sig("(x: u8) -> u8");
        let err = run_cmd(&crasher, "f", &s, &[vec![Value::UInt(1)]], DEFAULT_TIMEOUT).unwrap_err();
        assert!(err.to_string().contains("crashed"), "{err:#}");
        assert!(err.to_string().contains("boom"), "{err:#}");

        let proto =
            run_cmd(&bad_json, "f", &s, &[vec![Value::UInt(1)]], DEFAULT_TIMEOUT).unwrap_err();
        assert!(
            format!("{proto:#}").contains("exactly one of 'ok' or 'error'"),
            "{proto:#}"
        );
    }
}
