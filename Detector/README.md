# argspoof: 4-layer detector for process argument spoofing (MITRE T1564.010)

Detection only — nothing is written into a target process. Windows 10/11 x64, Python 3.12 x64,
**run from an elevated (Administrator) terminal**: the ETW kernel sessions and `PROCESS_VM_READ` need it.

## Quick start

```powershell
cd Detector
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m pytest -q          # 171 hermetic tests, 4 skipped (see below)
.\run.cmd --selftest                         # elevated: negative control + latency, ~15 s
.\run.cmd --out alerts.jsonl --signals-out signals.jsonl -v
```

`run.cmd` just calls `.venv\Scripts\python.exe -m argspoof %*` with this folder as the working directory, so the
detector can also be started as `.\.venv\Scripts\python -m argspoof`.

| Need | Command (from this folder) |
|---|---|
| Unit tests (175: 171 hermetic + 4 lab) | `.venv\Scripts\python -m pytest -q` |
| True-positive test with the real technique (elevated) | `$env:ARGSPOOF_LAB="1"; .venv\Scripts\python -m pytest tests/test_lab_true_positive.py -v` |
| End-to-end self-check (negative control, latency) | `.\run.cmd --selftest` |
| Detect, alerts to `alerts.jsonl` | `.\run.cmd` (Ctrl+C to stop) |
| Detect with every signal logged | `.\run.cmd --signals-out signals.jsonl -v` |
| Raw sensor events (diagnostics) | `.\run.cmd --dump-events --duration 10` |

## What is verified

Two kinds of check, both required: `--selftest` proves *no false positives* on benign activity, and
`tests/test_lab_true_positive.py` proves the detector *does* fire on a real spoofed command line —
`lab/peb_overwrite.py` rewrites the PEB of a child it created suspended, ctypes only, no compiler.
The four end-to-end cases there are skipped unless `ARGSPOOF_LAB=1` in an elevated shell; all six passed on
Windows 11 build 26200 (2026-11-26). The two payload-only checks run in any user session.

Detected end to end on the real technique: `L1_MISMATCH` (string replaced), `L1_LENGTH_TRUNCATED` (`Length` shrunk),
`L2_REMOTE_WRITE_EARLY` / `L2_REMOTE_WRITE` (the `OpenProcess`+`VM_WRITE` itself, before or after the child ran),
`L2_SUSPENDED_START` (created suspended and never resumed).

## Files

| Path | Contents |
|---|---|
| `BAO_CAO_KY_THUAT.md` | technical report (Vietnamese): architecture, measured numbers, findings, limits |
| `docs/PLAN.md` | original implementation plan, kept for traceability |
| `detector.json` | every tunable, including all signal weights |
| `argspoof/` | detector code; only `sensors/` touches Win32 |
| `argspoof/profiles.json` | Layer 3 behaviour profiles |
| `lab/` | the PEB-overwrite payload and how to run it (`lab/README.md`) |
| `tests/` | hermetic tests + real ETW/Sysmon fixtures in `tests/fixtures/` |
| `sysmon/sysmon-argspoof.xml` | minimal Sysmon config (EID 1 and 25) |

## Sysmon (optional, recommended)

With Sysmon running the detector adds an independent second baseline (`L1_BASELINE_DISAGREE`, works for processes that
already exited), `OriginalFileName` masquerade detection and image-tampering signals. Without it everything else still
works; the detector degrades quietly and says so at startup.

```powershell
# download Sysmon yourself (Sysinternals), then, in an elevated shell:
<path>\Sysmon64.exe -accepteula -i sysmon\sysmon-argspoof.xml   # install with this config
<path>\Sysmon64.exe -c sysmon\sysmon-argspoof.xml               # update config
<path>\Sysmon64.exe -u force                                    # remove completely
```

Set `"sysmon_enabled": false` in `detector.json` to skip Sysmon entirely.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `ERROR: ETW kernel sessions need Administrator rights` | shell is not elevated |
| `required ETW session NT Kernel Logger failed to start ... WinError 183` | another tool holds the single system-wide `NT Kernel Logger` session. `logman stop "NT Kernel Logger" -ets`, or `--force-stop-kernel-logger` if you are sure it is not someone else's (an EDR's session must not be stopped) |
| `WARNING: degraded layers ... ['audit']` | the OpenProcess audit session is unavailable: `L2_REMOTE_WRITE*` will be missing, other layers unaffected |
| `WARNING: degraded layers ... ['sysmon']` | Sysmon driver not running (`sc query SysmonDrv`) |
