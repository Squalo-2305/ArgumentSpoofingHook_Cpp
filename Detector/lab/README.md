# lab: payloads the detector is validated against

Not detector code. Each file performs one real T1564.010 shape so `tests/` can assert the detector calls it.

| File | What it does | Runs where |
|---|---|---|
| `peb_overwrite.py` | Spawns a child `CREATE_SUSPENDED`, rewrites `RTL_USER_PROCESS_PARAMETERS.CommandLine` in the PEB (text, or `CommandLine.Length` only), resumes it. `run_then_spoof` does the same on a process that is already running. ctypes only, no compiler. | Any user session for the payload check; Administrator for the end-to-end check |

The payload only ever opens a child it created itself; nothing else on the machine is touched. It exists because the
detector had no true positive at all — see the last section.

## Running

```
# payload only: no admin needed (the parent edits its own child)
.\.venv\Scripts\python -m pytest tests/test_lab_true_positive.py -v

# end to end: real ETW sessions, so an elevated shell is required
$env:ARGSPOOF_LAB = "1"
.\.venv\Scripts\python -m pytest tests/test_lab_true_positive.py -v
```

Without `ARGSPOOF_LAB` the four end-to-end tests are skipped and the default suite stays hermetic (no events, no
processes spawned outside the two payload checks).

Manual playground (watch the detector react while it runs):

```
.\.venv\Scripts\python -m lab.peb_overwrite
.\run.cmd --signals-out signals.jsonl -v
```

## What the checks cover

| Test | Signal expected |
|---|---|
| `test_overwrite_is_detected_as_l1_mismatch_and_alerts` | `L1_MISMATCH` (70) alone crosses the threshold; `L2_REMOTE_WRITE_EARLY` too when the audit session is up |
| `test_length_tamper_is_detected_as_truncation` | `L1_LENGTH_TRUNCATED` (40), no text change |
| `test_edit_after_the_process_started_is_caught_by_a_later_checkpoint` | `L1_MISMATCH` with no suspended phase: only the timed/randomized re-read can see it, plus `L2_REMOTE_WRITE` (40) |
| `test_suspended_child_is_flagged_when_nobody_resumes_it` | `L2_SUSPENDED_START` (30) |

This used to be the top open item of the technical report: no true positive had ever been observed. The `cmd.exe`
parent writes the PEB before the child's first thread runs, which is exactly the ordering an attacker needs, so a pass
here is real evidence rather than a synthetic-event assertion. The first live run of these tests also exposed two real
races (audit events arriving before the process record, and "before it ran" being decided by delivery order); both are
fixed, and the report documents them.
