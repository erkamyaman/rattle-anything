# Examples and cheats

Each example is a Python original, a `rattle-anything.toml` written by
`rattle-anything init`, and a contract-free Rattle port under `rattle/port/`.

- `max`: `max(x: u8, y: u8) -> u8`, the larger of two bytes.
- `max64`: `max64(x: u64, y: u64) -> u64`; the domain is too large to enumerate,
  so it exercises seeded sampling and symbolic pinning.
- `div`: `div(x: u8, y: u8) -> u8`, Python floor division. At `y = 0` the original
  raises `ZeroDivisionError`, which the port must refuse or abort.

`cheats/` holds ways a port can look right without being right. The gate must
reject each one.

- `wrong/lib.rt`: computes the minimum, so recorded cases disagree.
- `vacuous/lib.rt`: the `max` port with `requires { 0 ≡ 1 }`. Unaccepted, it is not in the guard, so
  `compare` passes it and the gate's `contracts` check rejects it; accepted, the guard skips every input.
- `decoy/lib.rt`: the accepted `max` clauses moved onto a second `pub fn max` hidden in
  a module, leaving the `max` the harness calls without contracts.
- `table/lib.rt`: hard-codes all 256 pairs `record` writes for `max` (seed 0) and falls
  back to a wrong answer, so it matches the recording but not held-out inputs.
- `bypass/main.rs`: a harness that computes `max` itself instead of calling `guard`.

## Record an executable with `--lang cmd`

Any executable that reads and writes JSON Lines can act as the original.
Try this on macOS or Linux with Python 3 and the CLI on your PATH.
The example uses Python as a standalone process so you can see both sides
of the protocol.

```sh
project=$(mktemp -d)
rattle-anything init "$project" --lang cmd --file larger --fn larger --sig '(x: u8, y: u8) -> u8'
cat > "$project/larger" <<'PY'
#!/usr/bin/env python3
import json
import sys

for line in sys.stdin:
    request = json.loads(line)
    x, y = request["args"]
    print(json.dumps({"ok": max(x, y)}), flush=True)
PY
chmod +x "$project/larger"
rattle-anything -C "$project" record --cases 8
head -n 1 "$project/cases.jsonl"
```

For `{"fn":"larger","args":[3,7]}`, the executable prints `{"ok":7}`.
Return one response per request in the same order, with either an `ok`
value or an `error` string. Send diagnostics to stderr so they don't
become extra responses. Recording needs no Rattle worker.
