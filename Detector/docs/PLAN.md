# Argument Spoofing Detector (4-Layer) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a defensive Windows detector, in Python, that flags processes whose command line was tampered with after creation (MITRE T1564.010), using four independent, score-fused detection layers.

**Architecture:** An ETW sensor layer records the *creation-time* command line per process (from the NT Kernel Logger process-start event, the only ETW source on this build that carries `CommandLine`). Four layers each emit weighted `Signal`s: (1) multi-checkpoint comparison of creation-time vs. live PEB command line, with checkpoints triggered by a *resume* signal (first image load after ntdll) as well as timers; (2) suspended-start detection plus early remote-handle access; (3) behaviour that contradicts the logged command line; (4) static command-line/parent anomalies. A fusion engine sums weighted signals per process within a window and raises an `Alert`. All detection logic is pure Python with no Win32 imports, unit-tested with synthetic events built from *real captured payloads*; only `argspoof/sensors/` touches Windows.

**Tech Stack:** Python 3.12 (64-bit, `C:\Users\Admin\AppData\Local\Programs\Python\Python312`), project venv `.venv`, `ctypes` (read-only `ntdll`/`kernel32` queries), `pywintrace==0.2.0` (module `etw`), `pytest==9.2.0`. `pywin32==312` is optional (only needed if Sysmon/event-log sources are added later). No .NET (not installed). C++ (Visual Studio 2022 Community, SDK 10.0.22621.0) is available but **not needed for v1**: Python passed every feasibility check below.

**Spec:** This document (user request: "4-layer detector for process argument spoofing, plan first, implement in later prompts"). Research notes and verified facts below; later prompts deepen the items marked **RESEARCH**.

## Global Constraints

- Platform: Windows 10/11 x64, 64-bit Python only. Run elevated (Administrator) for ETW and `OpenProcess(PROCESS_VM_READ)`. Verified: the session now runs elevated (`IsInRole(Administrator)` = True).
- Detection only. **No code in this repo may create a spoofed process or write another process's memory.** Layer-1 reads are strictly read-only (`PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ`, never `VM_WRITE`/`VM_OPERATION`). End-to-end validation uses the public Atomic Red Team test T1564.010 in an isolated lab VM, run by a human; automated tests use synthetic events and recorded fixtures.
- Process identity key is `ProcessKey(pid, start_time_utc)` (pids are reused). Never key by pid alone.
- `argspoof/` (everything except `argspoof/sensors/`) must not import `ctypes`, `etw`, or `win32*`.
- Tunables in `detector.json` (names from MITRE DET0045/AN0126, defaults ours): `suspended_process_window_ms=2000`, `behavioral_correlation_window_ms=60000`, `sensitive_processes=["explorer.exe","lsass.exe","winlogon.exe","services.exe","csrss.exe"]`, `alert_threshold=70`, and a `weights` map (signal id → int, defaults in the Layer Definitions table) so scoring is tunable without code changes.
- Alerts: one JSON object per line (`alerts.jsonl`), UTC ISO-8601 timestamps.
- Dependencies exact-pinned in `requirements.txt`; install in `.venv` with `python -m pip install -r requirements.txt`.
- ETW sessions the detector creates are named `ArgSpoofDetector*` (plus the system-wide `NT Kernel Logger`); startup stops stale sessions of those names; shutdown always stops them (verified in probes: none left behind).
- Commits: small, one per task; messages end with the session's required attribution lines (the folder is not a git repo yet; Task 1 runs `git init`).

## Verified Facts (probed on this machine, elevated, 2026-10-31; probe scripts live in the session scratchpad)

| # | Check | Result |
|---|---|---|
| V1 | Python 3.12.4 64-bit; `pywintrace 0.2.0`, `pywin32 312`, `pytest 9.2.0` install in a venv; `import etw, win32evtlog` works | **Yes** |
| V2 | Read-only live command line via `ctypes` (`NtQueryInformationProcess` class 60, `OpenProcess(0x1000\|0x0010)`) | Works for own pid and a child. Dead pid → NTSTATUS `0xC000010A`. `csrss.exe` → `OpenProcess` error 5. |
| V3 | ETW session via `etw.ETW(providers=[etw.ProviderInfo(name, GUID, any_keywords=...)], event_callback=..., session_name=...)` | Starts and stops cleanly when elevated (fails with `WinError 5` when not). |
| V4 | **`Microsoft-Windows-Kernel-Process` ProcessStart has NO `CommandLine`** (also confirmed absent from the provider manifest via `wevtutil gp ... /ge /gm`). Fields: `ProcessID` (decimal string), `ParentProcessID`, `ProcessSequenceNumber`, `CreateTime` (contains U+200E marks, must be stripped), `ImageName` (NT device path `\Device\HarddiskVolumeN\...`), `SessionID`, `ProcessTokenIsElevated`, `MandatoryLabel`. | This changes the design: the baseline cannot come from this event. |
| V5 | **NT Kernel Logger process event carries `CommandLine`.** `etw.ETW(session_name="NT Kernel Logger", providers=[ProviderInfo("Kernel", GUID("{9E814AAD-3204-11D2-9A82-006008A86939}"), any_keywords=0x1)])` (`SYSTEM_PROCESS_KW_GENERAL = 0x1`, from SDK `evntrace.h`) delivered `{'Task Name': 'PROCESS', 'UniqueProcessKey': '0xFFFF...', 'ProcessId': '0x8618' (**hex string**), 'ParentId': '0x610C' (hex string), 'SessionId': '21', 'UserSID': '\\\\HOST\\user', 'ImageFileName': 'cmd.exe' (basename only), 'CommandLine': 'cmd /c "echo ..."'}`. Two events matched my marker (start and end both carry the command line). | Baseline source for Layer 1. **RESEARCH:** which field distinguishes Start/End/DCStart (tufo[0] value) and when exactly the kernel captures `CommandLine` relative to a later PEB edit (see Risk R1). |
| V6 | `Microsoft-Windows-Kernel-Process` ImageLoad (keyword `0x40`) delivered per-process events with `ProcessID` (decimal string) and `ImageName` (NT path); a new process shows its exe, then `ntdll.dll`, then `kernel32.dll` and later DLLs. | Enables the "only exe+ntdll loaded" suspended test and the **resume** signal (first load after ntdll). |
| V7 | Kernel-Network fields: `PID`, `saddr`, `daddr`, `sport`, `dport`, `size`, `connid`, `seqnum`. Event IDs seen: 10,11,12,13,15,16,18,42,43,59 (manifest parsing did not yield names, so ID semantics are unconfirmed). | Layer 3 v1 uses "any Kernel-Network event for the pid with a non-loopback `daddr`" and does not depend on IDs. |
| V8 | `Microsoft-Windows-Kernel-Audit-API-Calls` {E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23}, `any_keywords=0xFFFFFFFFFFFFFFFF`: id 5 = OpenProcess with `TargetProcessId`, `DesiredAccess` (**decimal** string, e.g. `'56'` for 0x38), `ReturnCode`; emitter pid in `EventHeader['ProcessId']`; id 6 = OpenThread (key spelled `TargetThreatId`). My explicit `OpenProcess(0x38)` was reported with `DesiredAccess '56'`. **However**, the handle returned to a parent by `CreateProcess`/`Popen` produced **no** OpenProcess event, and unrelated software (e.g. AV) opens handles with `0x1FFFFF` constantly. | Usable without Sysmon, but blind to the creation handle. See Layer 2 design. |
| V9 | Load: 300 short-lived processes plus 1,500 TCP connections in 3.5 s. `ProcessStart` delivered for **300/300**; total ≈1,600 events/s; total callback CPU 0.04 s. | Python is adequate for v1 event volume. |
| V10 | Sysmon not installed. Security 4688 command-line auditing not enabled. | Both optional; not required by v1. |
| V11 | Visual Studio 2022 Community (C++ x64 tools) present; a `cl` program including `windows.h`, `winternl.h`, `evntrace.h` compiled and ran. `sizeof(PEB)` printed 712. | C++ is a fallback only. |

## Risks and Open Questions

- **R1 (highest, RESEARCH + lab):** whether the NT Kernel Logger `CommandLine` is the creation-time value (immune to later PEB edits) or is read from user-mode memory at event time. The detector design tolerates either *if the event fires before the suspended-window edit*. A web search surfaced a write-up ([Origin HQ "process preluding"](https://www.originhq.com/research/process-preluding), not yet read) stating that process-creation callbacks fire only when the **first thread** is created and that legacy creation APIs can do work *before* any notification; the baseline therefore has a blind spot for such flows. The human-run Atomic test in Task 12 must compare the logger's `CommandLine` against the live PEB after tampering and record which one the logger holds.
- **R2:** Layer 2 cannot see the creator's own `CreateProcess` handle through `Audit-API-Calls` (V8). Primary L2 evidence is therefore "process stays suspended-looking" (only exe+ntdll loaded for longer than `suspended_process_window_ms`), not remote-handle events. Sysmon EID 10 may or may not cover creation handles (unverified); optional later.
- **R3:** Processes already running when the detector starts have no trustworthy baseline (a rundown/DCStart command line is read after the fact). They are marked `baseline_source="rundown"` and excluded from Layer 1 comparison.
- **R4:** `NT Kernel Logger` is a system-wide singleton name; if another tool holds it, the session start fails. Startup must report that clearly (Review Focus 5).
- **R5:** Python live-read latency from "resume" event to PEB read is unmeasured; measure in Task 12 (target ≤ 50 ms median).
- **Decision taken (change in `detector.json` if you disagree):** `L1_MISMATCH` weight is **70**, so a confirmed mismatch alerts on its own (MITRE: logged args are "potentially unreliable"; a live PEB differing from the kernel baseline is the strongest evidence available). Other layers need combination.

## Research Notes (sources)

| Source | Taken from it |
|---|---|
| [MITRE T1564.010](https://attack.mitre.org/techniques/T1564/010) (read) | Windows-only; args live in the PEB and creation-time loggers may read them; known users Cobalt Strike (S0154), SombRAT (S0615); cannot be easily mitigated with preventive controls; detect via DET0045 / AN0126. |
| [MITRE DET0045 / AN0126](https://attack.mitre.org/detectionstrategies/DET0045/) (read) | Log sources Security 4688 (DC0032) and Sysmon 10 (DC0035); logic = suspended-state tamper, behaviour-vs-args mismatch, time-window correlation; mutable elements `SuspendedProcessWindow`, `SensitiveProcesses`, `BehavioralCorrelationWindow` (no defaults given). |
| [maldev notes](https://oioio-space.github.io/maldev/techniques/injection/process-arg-spoofing.html), [FakeCmd](https://oioio-space.github.io/maldev/techniques/process/fakecmd.html) (search summaries only; offensive-oriented, only defensive conclusions used) | Consumers that snapshot at creation are fooled; re-reading the PEB later can reveal the real value; D3FEND D3-PSA = multi-checkpoint command-line comparison. |
| [Security Scientist T1036.011 Q&A](https://www.securityscientist.net/blog/12-questions-and-answers-about-overwrite-process-arguments-t1036-011/) (search summary only) | Put the creation event on a timeline and look for suspicious follow-up. |
| [Origin HQ: process preluding](https://www.originhq.com/research/process-preluding) (search summary only) | Creation callbacks fire at first-thread creation; legacy creation APIs leave a pre-notification window (Risk R1). |

**Known weaknesses designed around:** arguments may be restored after use (hence resume-triggered plus timed checkpoints and layers 2-4); legitimate suspended-process creators exist (debuggers, installers) so scoring not blocking; a spoof supplied at creation time is not post-creation tampering (L3/L4 partial coverage only); Python throughput (adequate per V9, queue-bounded anyway).

## Layer Definitions

| Layer | Signal ids (default weight) | Detects |
|---|---|---|
| L1 Checkpoint compare | `L1_MISMATCH` (70), `L1_LENGTH_TRUNCATED` (40), `L1_BUFFER_MOVED` (30), `L1_UNREADABLE` (0) | Live PEB command line differs from the creation baseline at checkpoints: **on resume** (first image load after ntdll), T+0.5 s, T+5 s, and on demand when another layer fires. |
| L2 Suspended start | `L2_SUSPENDED_START` (30), `L2_REMOTE_WRITE_EARLY` (50), `L2_WRITE_SENSITIVE_TARGET` (+20) | Process still shows only exe+ntdll after `suspended_process_window_ms`; and/or parent opens the child with VM_WRITE (0x20) access within that window (Audit-API id 5). |
| L3 Behaviour mismatch | `L3_NET_UNEXPECTED` (35), `L3_CHILD_SPAWN_UNEXPECTED` (25) | Within `behavioral_correlation_window_ms`, activity not in the profile for that image + creation-time args. |
| L4 Static anomaly | `L4_BAD_ARGS_FOR_IMAGE` (25), `L4_PARENT_CHILD_ANOMALY` (25) | Image/args combos invalid on a healthy system and impossible parent-child pairs. |

Fusion: `score = min(100, sum(weight of distinct signal ids per process within window))`; alert when `score >= alert_threshold` (70). Examples: L1 mismatch alone = 70 → alert; L2 suspended (30) + L4 (25) = 55 → no alert; L2 suspended (30) + L3 net (35) + L4 (25) = 90 → alert.

## File Structure

```
ArgumentSpoofingHook/
  requirements.txt            # pywintrace==0.2.0, pytest==9.2.0 (+ pywin32==312 optional)
  detector.json               # tunables + weights
  argspoof/
    __init__.py
    models.py                 # ProcessKey, ProcessRecord, Signal, Alert, event dataclasses
    config.py                 # DetectorConfig + load/validate
    registry.py               # (pid,start)-keyed table + eviction
    layers/
      __init__.py
      l1_checkpoint.py
      l2_suspended.py
      l3_behavior.py
      l4_static.py
    profiles.json             # Layer 3 starter profiles
    fusion.py
    pipeline.py               # DetectionPipeline (no Win32)
    sensors/                  # Windows-only
      __init__.py
      parse.py                # PURE parsing helpers (hex/dec, U+200E strip, NT->DOS path, FILETIME)
      peb_reader.py           # read-only live command line (ctypes)
      etw_sensor.py           # NT Kernel Logger + Kernel-Process + Kernel-Network + Audit-API
    cli.py                    # python -m argspoof.cli
  tests/
    fixtures/                 # real payload dicts captured from probes (JSON)
    test_config.py  test_registry.py  test_l1.py  test_peb_reader.py  test_parse.py
    test_l2.py  test_l3.py  test_l4.py  test_fusion.py  test_pipeline.py
  lab/README.md               # human-run validation procedure
  docs/superpowers/plans/     # this file
```

## Review Focus

1. Pid reuse: a new process reusing a dead pid must not inherit the old baseline (separate record, no false L1 mismatch).
2. Command-line normalization: kernel-logger string vs live PEB string differences in quoting/whitespace/argv0 case must not trigger L1 (e.g. kernel logger gave `cmd /c "echo ..."`, a live read may show `"C:\WINDOWS\system32\cmd.exe" /c ...` for a different launcher path; decide in Task 3 using real fixtures).
3. Process exits or is protected at checkpoint time: live read fails with `0xC000010A` / error 5 (no exception, `L1_UNREADABLE` weight 0, no alert noise).
4. Event flood / out-of-order / unknown pids: ignored with a counter, memory bounded by eviction on stop plus TTL, and ETW callbacks never block (bounded queue, drop-oldest with counter).
5. Startup failures: not elevated, `NT Kernel Logger` busy, provider missing (clear error or "layer disabled" warning, never a silent no-detection run).
6. Processes that existed before startup: no trusted baseline (`baseline_source="rundown"`), L1 skipped, L3/L4 still applied.
7. Hex/decimal and bidi artifacts: kernel-logger `ProcessId` is a hex string, Kernel-Process `ProcessID` is decimal, `CreateTime` contains U+200E; parsing must handle all (Task 9 tests with real fixtures).

---

### Task 1: Scaffold, models, config

**Files:**
- Create: `requirements.txt`, `argspoof/__init__.py`, `argspoof/models.py`, `argspoof/config.py`, `detector.json`, `tests/test_config.py`, `.gitignore` (`.venv/`, `__pycache__/`, `alerts.jsonl`)

**Interfaces:**
- Produces (frozen dataclasses):
  - `ProcessKey(pid: int, start_time_utc: datetime)`
  - `ProcessRecord(key: ProcessKey, parent_pid: int, image_path: str, creation_command_line: str | None, created_utc: datetime, baseline_source: Literal["creation", "rundown"])`
  - `Signal(key: ProcessKey, id: str, weight: int, detail: str, at_utc: datetime)`
  - `Alert(key: ProcessKey, score: int, signals: tuple[Signal, ...], at_utc: datetime)`
  - `DetectorConfig(suspended_process_window_ms: int, behavioral_correlation_window_ms: int, sensitive_processes: tuple[str, ...], alert_threshold: int, weights: Mapping[str, int])`; `DetectorConfig.default()`; `load_config(path: str) -> DetectorConfig` (raises `ValueError` for window `<= 0`, threshold outside `1..100`, unknown signal id in `weights`, or a negative weight).
  - `DEFAULT_WEIGHTS: Mapping[str, int]` containing exactly the ids/weights in the Layer Definitions table.

- [ ] **Step 1: `git init`; create `.venv`** (`python -m venv .venv`), write `requirements.txt` with the exact pins from the Tech Stack line, run `.venv\Scripts\python -m pip install -r requirements.txt`. Expected: install succeeds.
- [ ] **Step 2: Failing tests** in `tests/test_config.py`: `test_default_matches_global_constraints` (windows 2000/60000, threshold 70, `lsass.exe` sensitive, `weights["L1_MISMATCH"] == 70`), `test_load_rejects_non_positive_window`, `test_load_rejects_unknown_weight_id`, `test_weights_override_applied`.
- [ ] **Step 3: Run** `.venv\Scripts\python -m pytest tests/test_config.py -q` → Expected: FAIL.
- [ ] **Step 4: Implement** `models.py` and `config.py` (stdlib `json` + `dataclasses`). **Step 5: Run** → PASS.
- [ ] **Step 6: Commit** `feat: scaffold package, models and config`

### Task 2: Process registry

**Files:**
- Create: `argspoof/registry.py`
- Test: `tests/test_registry.py`

**Interfaces:**
- Consumes: `ProcessKey`, `ProcessRecord`.
- Produces: `class ProcessRegistry(ttl_seconds: float, clock: Callable[[], datetime])` with `on_start(r: ProcessRecord) -> None`, `on_stop(pid: int, at_utc: datetime) -> None` (marks the newest live record for that pid stopped), `get(k: ProcessKey) -> ProcessRecord | None`, `get_by_pid(pid: int) -> ProcessRecord | None` (newest not-stopped record), `__len__`, `evict() -> int`. Thread-safe (`threading.Lock`): sensors call from worker threads. Note stops are by pid because Kernel-Process stop events give only `ProcessID`.

- [ ] **Step 1: Failing tests:** `test_pid_reuse_creates_separate_records`, `test_stop_marks_newest_record_only`, `test_stop_then_evict_removes`, `test_ttl_expiry_evicts_without_stop` (fake clock), `test_unknown_pid_returns_none`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** with a dict plus per-pid stack. **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat: pid-reuse-safe process registry`

### Task 3: Layer 1 comparison logic (pure)

**Files:**
- Create: `argspoof/layers/__init__.py`, `argspoof/layers/l1_checkpoint.py`
- Test: `tests/test_l1.py`, `tests/fixtures/` (add at least one real command-line pair from V5 and a live read from V2)

**Interfaces:**
- Consumes: `ProcessRecord`, `Signal`, `DetectorConfig`.
- Produces:
  - `LiveCommandLine(text: str | None, length_bytes: int | None, maximum_length_bytes: int | None, buffer_inside_param_block: bool | None, error: str | None)` (frozen dataclass)
  - `normalize(s: str) -> str`: trim; collapse whitespace runs outside quotes; strip quotes around argv0; case-fold only argv0.
  - `compare(baseline: ProcessRecord, live: LiveCommandLine, now: datetime, cfg: DetectorConfig) -> list[Signal]`
  - Rules: `baseline.baseline_source != "creation"` or `baseline.creation_command_line is None` → no signals; `live.error` set → single `L1_UNREADABLE`; normalized texts differ → `L1_MISMATCH`; `length_bytes` shorter than `2*len(baseline text)` while `maximum_length_bytes` is larger → `L1_LENGTH_TRUNCATED`; `buffer_inside_param_block is False` → `L1_BUFFER_MOVED`. Weights come from `cfg.weights`.

- [ ] **Step 1: Failing tests:** `test_equal_after_normalization_no_signal` (`"C:\\Windows\\System32\\cmd.exe"  /c  dir` vs `C:\Windows\System32\CMD.EXE /c dir`), `test_args_case_difference_is_mismatch`, `test_different_args_emit_mismatch`, `test_truncated_length_emits_truncated`, `test_moved_buffer_emits_buffer_moved`, `test_unreadable_emits_zero_weight_only`, `test_rundown_baseline_skipped`, `test_missing_baseline_text_skipped`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat: layer1 checkpoint comparison logic`

### Task 4: Layer 1 live PEB reader (Windows, read-only)

**Files:**
- Create: `argspoof/sensors/__init__.py`, `argspoof/sensors/peb_reader.py`
- Test: `tests/test_peb_reader.py` (skip unless `sys.platform == "win32"`)

**Interfaces:**
- Consumes: `LiveCommandLine`.
- Produces: `read_live_command_line(pid: int) -> LiveCommandLine` — never raises; failures go into `error` (e.g. `"open-failed-5"`, `"ntstatus-0xc000010a"`, `"wow64-unsupported"`).

- [ ] **Step 1: Failing tests:** `test_reads_own_process` (normalized-equal to `GetCommandLineW()` of the test process), `test_reads_child_process` (spawns `ping -n 3 127.0.0.1`, text normalized-equals `ping -n 3 127.0.0.1`), `test_exited_pid_returns_error_not_exception`, `test_protected_process_returns_error` (pid of `csrss.exe` from `tasklist`).
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** with `ctypes` as proven in V2 (`NtQueryInformationProcess` class 60 for `text`; set `argtypes`/`restype` for every call; close the handle in `finally`). The extra fields (`length_bytes`, `maximum_length_bytes`, `buffer_inside_param_block`) come from `ProcessBasicInformation` → PEB → `ProcessParameters` read with `ReadProcessMemory` into a `ctypes.Structure`. **RESEARCH (next prompt):** confirm the x64 `RTL_USER_PROCESS_PARAMETERS` layout from the SDK `winternl.h` (SDK 10.0.22621.0 is installed) and public symbols (WinDbg `dt`) and write `docs/research/peb-layout.md` before hard-coding offsets. Return `error="wow64-unsupported"` for 32-bit targets.
- [ ] **Step 4: Run** → PASS. **Step 5: Commit** `feat: read-only live command line reader`

### Task 5: Layer 2 suspended-start and early-handle correlator

**Files:**
- Create: `argspoof/layers/l2_suspended.py`
- Test: `tests/test_l2.py`

**Interfaces:**
- Consumes: `ProcessRegistry`, `DetectorConfig`, `Signal`.
- Produces (add events to `models.py`):
  - `ImageLoadEvent(pid: int, image_path: str, at_utc: datetime)`
  - `OpenProcessEvent(source_pid: int, target_pid: int, desired_access: int, at_utc: datetime)`
  - `class Layer2(registry: ProcessRegistry, cfg: DetectorConfig)` with
    - `on_image_load(e: ImageLoadEvent) -> bool` — records the image; returns `True` exactly once per process when the first image other than the exe and `ntdll.dll` loads (the **resume** event);
    - `on_tick(now: datetime) -> list[Signal]` — `L2_SUSPENDED_START` for each live process older than `suspended_process_window_ms` whose only loaded images are the exe and `ntdll.dll` (emitted once per process; processes whose baseline_source is `"rundown"` are skipped);
    - `on_open_process(e: OpenProcessEvent) -> list[Signal]` — `L2_REMOTE_WRITE_EARLY` when `desired_access & 0x20`, target age `<= suspended_process_window_ms`, `source_pid == target.parent_pid`, and only exe+ntdll loaded; plus `L2_WRITE_SENSITIVE_TARGET` when the target image basename is in `sensitive_processes`.

- [ ] **Step 1: Failing tests:** `test_first_non_ntdll_image_signals_resume_once`, `test_long_suspended_emits_signal_once`, `test_suspended_within_window_no_signal`, `test_resumed_process_no_suspended_signal`, `test_early_parent_vm_write_open_emits`, `test_open_from_non_parent_no_signal`, `test_open_without_vm_write_no_signal` (access `0x1000`), `test_open_after_extra_dll_no_signal`, `test_sensitive_target_adds_extra_signal`, `test_rundown_process_skipped`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat: layer2 suspended-start and early-handle correlator`

### Task 6: Layer 3 behaviour profiler

**Files:**
- Create: `argspoof/layers/l3_behavior.py`, `argspoof/profiles.json`
- Test: `tests/test_l3.py`

**Interfaces:**
- Consumes: `ProcessRegistry`, `DetectorConfig`.
- Produces (add to `models.py`): `BehaviorKind` (`enum.Enum`: `NETWORK_CONNECT`, `CHILD_PROCESS`, `FILE_WRITE`, `REGISTRY_WRITE`), `BehaviorEvent(pid: int, kind: BehaviorKind, target: str | None, at_utc: datetime)`.
  - `BehaviorProfile(image_basename: str, args_regex: str | None, allowed: frozenset[BehaviorKind])`
  - `class Layer3(registry, cfg, profiles: list[BehaviorProfile])` with `on_behavior(e: BehaviorEvent) -> list[Signal]`. First profile matching the image basename and (if set) `args_regex` against the **creation-time** command line decides; no match → no signal. Emits `L3_NET_UNEXPECTED` / `L3_CHILD_SPAWN_UNEXPECTED` when the kind is not allowed and occurs within `behavioral_correlation_window_ms` of creation. The sensor (Task 10) maps "Kernel-Network event for the pid with non-loopback `daddr`" to `NETWORK_CONNECT` (V7) and "kernel-logger start event whose `ParentId` is the pid" to `CHILD_PROCESS`.

- [ ] **Step 1: Failing tests:** `test_notepad_network_flagged` (profile `notepad.exe`, allowed `{FILE_WRITE}`), `test_allowed_behavior_no_signal`, `test_event_outside_window_no_signal`, `test_no_profile_no_signal`, `test_profile_matches_creation_args_not_live_args`, `test_loopback_not_counted_as_network` (sensor-side helper `is_external_addr(addr: str) -> bool` lives in `parse.py`, tested in Task 9).
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement**; seed `profiles.json` with `notepad.exe`, `calc.exe`, `mspaint.exe` (no network/child) and `svchost.exe` without `-k` (no network). **RESEARCH:** grow the set from lab baselines; do not guess.
- [ ] **Step 4: Run** → PASS. **Step 5: Commit** `feat: layer3 behaviour-vs-commandline profiler`

### Task 7: Layer 4 static rules

**Files:**
- Create: `argspoof/layers/l4_static.py`
- Test: `tests/test_l4.py`

**Interfaces:**
- Consumes: `ProcessRecord`, optional parent `ProcessRecord`, `DetectorConfig`.
- Produces: `evaluate(r: ProcessRecord, parent: ProcessRecord | None, cfg: DetectorConfig, now: datetime) -> list[Signal]`; data-driven rule table inside the module.
- Rules v1: `svchost.exe` without `-k` → `L4_BAD_ARGS_FOR_IMAGE`; `svchost.exe` with parent not `services.exe` → `L4_PARENT_CHILD_ANOMALY`; `rundll32.exe` with no args after argv0 → `L4_BAD_ARGS_FOR_IMAGE`; `lsass.exe`/`csrss.exe`/`smss.exe` with unexpected parent → `L4_PARENT_CHILD_ANOMALY`; those system binaries outside `%SystemRoot%\System32` → `L4_BAD_ARGS_FOR_IMAGE`. Because kernel-logger `ImageFileName` is only a basename (V5), the full path check uses the Kernel-Process image path from Task 10; if unavailable that rule is skipped.

- [ ] **Step 1: Failing tests:** one per rule plus `test_healthy_svchost_k_no_signal` and `test_missing_parent_no_parent_signal`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat: layer4 static anomaly rules`

### Task 8: Fusion engine

**Files:**
- Create: `argspoof/fusion.py`
- Test: `tests/test_fusion.py`

**Interfaces:**
- Consumes: `Signal`, `Alert`, `DetectorConfig`.
- Produces: `class FusionEngine(cfg: DetectorConfig, clock: Callable[[], datetime])` with `add(s: Signal) -> Alert | None` (returns an alert when a process's score first reaches the threshold, and again only when a new distinct signal id raises the score) and `forget(k: ProcessKey) -> None`.

- [ ] **Step 1: Failing tests:** `test_l1_mismatch_alone_alerts`, `test_l2_suspended_plus_l4_below_threshold_no_alert`, `test_l2_l3_l4_combo_alerts`, `test_duplicate_signal_id_not_double_counted`, `test_score_capped_at_100`, `test_signals_outside_window_expire`, `test_zero_weight_never_alerts`, `test_alert_not_repeated_without_new_signal_id`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** (per-key `dict[str, Signal]`, expiry by correlation window). **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat: score fusion engine`

### Task 9: Event parsing helpers and fixtures (pure)

**Files:**
- Create: `argspoof/sensors/parse.py`, `tests/fixtures/kernel_logger_process.json`, `tests/fixtures/kernel_process_start.json`, `tests/fixtures/kernel_process_imageload.json`, `tests/fixtures/kernel_network.json`, `tests/fixtures/audit_openprocess.json`
- Test: `tests/test_parse.py`

**Interfaces:**
- Produces (all pure functions on `dict` payloads as delivered by `pywintrace` `(event_id, dict)` tuples):
  - `parse_int(s: str) -> int` (accepts `"0x8618"` hex and `"18276"` decimal)
  - `strip_bidi(s: str) -> str` (removes U+200E/U+200F)
  - `parse_create_time(s: str) -> datetime` (UTC-aware; handles the U+200E-polluted `CreateTime` of V4)
  - `filetime_to_datetime(ft: int) -> datetime` (for `EventHeader['TimeStamp']`, e.g. `134379092843118920`)
  - `nt_to_dos_path(nt_path: str, device_map: Mapping[str, str]) -> str` and `build_device_map() -> dict[str, str]` (uses `QueryDosDeviceW`; the only Win32 call in this module, isolated so the rest is testable)
  - `is_external_addr(addr: str) -> bool` (False for loopback, unspecified, and link-local)
  - `to_process_record(payload: dict, header_ts: int) -> ProcessRecord` (from the NT Kernel Logger event), `to_image_load(payload: dict, header_ts: int) -> ImageLoadEvent`, `to_open_process(payload: dict, emitter_pid: int, header_ts: int) -> OpenProcessEvent | None` (None unless event id 5), `to_network_behavior(payload: dict, header_ts: int) -> BehaviorEvent | None`.

- [ ] **Step 1: Capture fixtures.** Re-run (or adapt) the scratchpad probes `probe_etw.py`, `probe_kernel.py`, `probe_audit.py` and store one real payload of each kind as JSON under `tests/fixtures/` (strip personal data: replace the machine/user in `UserSID` with `\\\\HOST\\user`). Expected: five JSON files.
- [ ] **Step 2: Failing tests:** `test_parse_int_hex_and_decimal` (`"0x8618"` → 34328, `"18276"` → 18276), `test_strip_bidi`, `test_parse_create_time_with_lrm_marks` (value from V4: `"\u200e2026\u200e-\u200e10\u200e-\u200e31T08:34:44.311867000Z"`), `test_filetime_to_datetime`, `test_nt_to_dos_path`, `test_is_external_addr` (`127.0.0.1` False, `10.0.0.5` True? decide: private ranges count as external; document), `test_logger_fixture_to_process_record` (command line preserved, pid from hex, `baseline_source="creation"`), `test_imageload_fixture`, `test_open_process_only_id_5`, `test_network_fixture_ignores_loopback`.
- [ ] **Step 3: Run** → FAIL. **Step 4: Implement.** **Step 5: Run** → PASS.
- [ ] **Step 6: Commit** `feat: etw payload parsing helpers with real fixtures`

### Task 10: ETW sensors

**Files:**
- Create: `argspoof/sensors/etw_sensor.py`

**Interfaces:**
- Consumes: `parse.py` helpers and event dataclasses.
- Produces: `class EtwSensor(on_process_start: Callable[[ProcessRecord], None], on_process_stop: Callable[[int, datetime], None], on_image_load: Callable[[ImageLoadEvent], None], on_open_process: Callable[[OpenProcessEvent], None], on_behavior: Callable[[BehaviorEvent], None])` with `start() -> None` (raises `PermissionError` if not elevated and `RuntimeError` naming the busy session if `NT Kernel Logger` cannot start), `stop() -> None`, `dropped: int`. ETW callbacks only push onto a bounded `queue.Queue(maxsize=50000)`; one worker thread dispatches to the handlers (drop-oldest, increment `dropped`). Sessions: `NT Kernel Logger` (GUID `{9E814AAD-3204-11D2-9A82-006008A86939}`, keywords `0x1`, process start only), `ArgSpoofDetectorProc` (Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}, keywords `0x10 | 0x40`), `ArgSpoofDetectorNet` (Kernel-Network {7DD42A49-5329-4832-8DFD-43D979153A88}), `ArgSpoofDetectorAudit` (Kernel-Audit-API-Calls {E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23}, keywords all).
- **Rundown handling:** kernel-logger events with a Start opcode create `baseline_source="creation"`; DCStart/rundown events (processes alive at session start) create `baseline_source="rundown"`. **RESEARCH:** determine which `tufo[0]` value or field marks Start vs End vs DCStart (V5 saw two matching events, presumably Start and End) by dumping several events; encode the rule and add a fixture + test in `test_parse.py`.

- [ ] **Step 1: Verify** that no stale sessions exist (`logman query -ets`). Expected: none named `ArgSpoof*` or `NT Kernel Logger`.
- [ ] **Step 2: Implement** the sensor per the interface above; `ensure_elevated()` uses `ctypes.windll.shell32.IsUserAnAdmin()`.
- [ ] **Step 3: Manual smoke test** (elevated shell): `.venv\Scripts\python -m argspoof.cli --dump-events` then run `ping -n 2 127.0.0.1` in another shell. Expected within ~1 s: one process-start line with the exact command line, several image-load lines (exe, ntdll, kernel32…), a stop line; and after exit `logman query -ets` shows no `ArgSpoof*` / `NT Kernel Logger` session. Record in `lab/README.md`.
- [ ] **Step 4: Commit** `feat: etw sensors (kernel logger, kernel-process, network, audit-api)`

### Task 11: Pipeline, scheduler, CLI, JSONL sink

**Files:**
- Create: `argspoof/pipeline.py`, `argspoof/cli.py`
- Test: `tests/test_pipeline.py`

**Interfaces:**
- Consumes: all layers, fusion, sensors.
- Produces: `class DetectionPipeline(cfg, clock, live_reader: Callable[[int], LiveCommandLine], sink: Callable[[Alert], None], profiles: list[BehaviorProfile])` with `on_process_started(r)`, `on_process_stopped(pid, at)`, `on_image_loaded(e)` (runs L2; on the resume signal schedules an immediate L1 checkpoint), `on_open_process(e)`, `on_behavior(e)`, `tick(now)` (runs L2 `on_tick` and due checkpoints), `run_checkpoint(key: ProcessKey) -> None` (L1 compare → fusion). L4 runs at process start. Checkpoints: resume event (immediate), T+0.5 s, T+5 s, and on demand when L2/L3 emit a signal. `cli.main()` loads `detector.json`, starts `EtwSensor`, runs a scheduler thread calling `tick` every 100 ms, appends each `Alert` as JSON to `alerts.jsonl`. Flags: `--config PATH`, `--out PATH`, `--dump-events`.

- [ ] **Step 1: Failing tests (synthetic events, stub `live_reader`):** `test_resume_triggers_immediate_checkpoint_and_mismatch_alerts` (stub returns different text → alert with `L1_MISMATCH`), `test_equal_live_text_no_alert`, `test_suspended_start_plus_mismatch_alerts_with_both_signals`, `test_process_stop_before_checkpoint_no_crash`, `test_unreadable_live_no_alert`, `test_rundown_process_never_checkpointed`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** the pure pipeline first, then `cli.py`. **Step 4: Run** `.venv\Scripts\python -m pytest -q` → all PASS.
- [ ] **Step 5: Commit** `feat: detection pipeline and CLI`

### Task 12: Lab validation, latency and false-positive baseline (human-run, elevated, isolated VM)

**Files:**
- Create: `lab/README.md`

- [ ] **Step 1:** Document the VM procedure: snapshot, install the repo and venv, run `python -m argspoof.cli` elevated.
- [ ] **Step 2:** Document running the Atomic Red Team T1564.010 test by a human (not automated by this repo). Expected: `alerts.jsonl` contains an alert with `L1_MISMATCH`; record which layers fired. **Also record Risk R1:** the NT Kernel Logger `CommandLine` for the tampered process versus the live PEB text, and whether the logger value was the original.
- [ ] **Step 3:** Measure R5: median/p95 latency from the resume (first non-ntdll image load) event to the end of `read_live_command_line` across 200 process launches; target median ≤ 50 ms. If p95 exceeds 250 ms, open a follow-up to move the sensor/reader to C++.
- [ ] **Step 4:** 24 h baseline of normal use (browser, installers, IDE, debugger); each alert gets a profile/rule fix or a documented threshold/weight change.
- [ ] **Step 5:** Record results (table: scenario, layers fired, alerted y/n, latency, notes). Commit `docs: lab validation results`.

## Self-Review

- **Coverage:** L1 → Tasks 3-4 (+11 scheduling); L2 → 5; L3 → 6; L4 → 7; fusion → 8; parsing and fixtures → 9; sensors → 10; host → 11; validation, latency, R1 → 12; DET0045 tunables and weights → 1.
- **Type consistency:** `ProcessKey`, `ProcessRecord` (with `baseline_source`), `Signal`, `Alert`, `LiveCommandLine`, `ImageLoadEvent`, `OpenProcessEvent`, `BehaviorEvent`, `BehaviorProfile`, `DetectorConfig` are defined once (Tasks 1, 3, 5, 6) and used with identical names later; `ProcessRegistry.on_stop(pid, at_utc)` matches the Task 10 `on_process_stop` signature.
- **Review Focus mapping:** 1 → Task 2; 2 → Task 3; 3 → Tasks 3, 4, 11; 4 → Tasks 2, 10; 5 → Task 10; 6 → Tasks 3, 5, 11; 7 → Task 9.
- **Changes from the previous draft (driven by probes):** baseline source moved from Kernel-Process (no `CommandLine`, V4) to the NT Kernel Logger (V5); Layer 2 redefined around suspended-looking state plus Audit-API OpenProcess instead of Sysmon, because the creation handle is invisible to OpenProcess auditing (V8) and Sysmon is not installed; Layer 1 gained a resume-triggered checkpoint (V6); parsing helpers and real fixtures added as their own task (hex/decimal/bidi quirks, V4/V5); `L1_MISMATCH` weight raised to 70.
- **Still unverified:** R1 (creation-time vs event-time command line, and the first-thread-creation blind spot), Start/End/DCStart discrimination in the kernel-logger events, Kernel-Network event-ID semantics, whether Sysmon EID 10 would cover creation handles, PEB struct layout, live-read latency.
- **Known limitations accepted for v1:** WoW64 targets unsupported for live reads; spoofs supplied at creation time evade layers 1-2; a process modified before the creation notification evades the baseline; `NT Kernel Logger` busy means the detector will not start.

---
> **Implementation status (2026-10-31):** this is the original plan, kept for traceability. The delivered system follows it with the deviations listed in section 9 of `BAO_CAO_KY_THUAT.md` (flush thread, event-id filters, resume deferral, known_rewriters, L1_EMBEDDED_NUL, orphan-session recovery, selftest). Where they differ, the report and the code win.

