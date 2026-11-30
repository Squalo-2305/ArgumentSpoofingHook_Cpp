# ArgumentSpoofingHook

Two halves of one study of **MITRE ATT&CK T1564.010 — Process Argument Spoofing** on Windows x64:

| Part | What it is | Language / stack |
|---|---|---|
| [`ArgumentSpoofingHook/`](ArgumentSpoofingHook) | Working PoC of the technique: rewrites `GetCommandLineW/A` and CRT `argv` inside a process (spawn-suspended or live attach) while the PEB keeps a different, "visible" command line | C++ / MSVC v143 |
| [`Detector/`](Detector) | Independent 4-layer **detector** for that technique: ETW sessions + read-only PEB sampling, weighted signal fusion, JSONL alerts, lab payload that produces real true positives | Python 3.12 |

The detector is not tied to the PoC: it detects the technique from kernel telemetry, whatever produced it.

> **Scope.** These are lab tools. Run the PoC only against processes you own, on an isolated VM, or in an authorized
> engagement. The detector is deliberately read-only towards its targets: it opens `PROCESS_QUERY_LIMITED_INFORMATION |
> PROCESS_VM_READ` and never writes into another process. The lab payload (`Detector/lab/peb_overwrite.py`) only edits a
> child process it created itself, and only when a test asks for it.

## Quick start

**Detector** (this is the part you can run right away):

```powershell
cd Detector
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m pytest -q          # 171 hermetic tests, 4 skipped
```

Start detecting in an **elevated** shell:

```powershell
.\run.cmd --out alerts.jsonl --signals-out signals.jsonl
```

Details, tunables, Sysmon setup and troubleshooting: [`Detector/README.md`](Detector/README.md).
Measured numbers, findings and known limits: [`Detector/BAO_CAO_KY_THUAT.md`](Detector/BAO_CAO_KY_THUAT.md) (Vietnamese).

**PoC** — open `ArgumentSpoofingHook.sln` in Visual Studio 2022 and build x64 Release, or:

```powershell
msbuild ArgumentSpoofingHook\ArgumentSpoofingHook.vcxproj /p:Configuration=Release /p:Platform=x64
```

Usage and internals: [`ArgumentSpoofingHook/README.md`](ArgumentSpoofingHook/README.md).

## Requirements

| Part | Needs |
|---|---|
| Detector | Windows 10/11 x64, Python 3.12 x64, Administrator shell (ETW kernel sessions), optional Sysmon with [`Detector/sysmon/sysmon-argspoof.xml`](Detector/sysmon/sysmon-argspoof.xml). Python deps: `pywintrace==0.2.0`, `pytest==9.2.0` |
| PoC | Visual Studio 2022 (v143), Windows SDK, x64 target |

## Repository layout

```
ArgumentSpoofingHook.sln
ArgumentSpoofingHook/          C++ PoC: main.cpp + process_target / module_utils / remote_memory /
                               code_patch / command_line_patch / remote_messagebox / win_error
Detector/                      Python detector
  argspoof/                    code (layers/, sensors/, pipeline, fusion, registry, config, cli)
  tests/                       171 hermetic tests + 4 admin-only lab tests, real ETW/Sysmon fixtures
  lab/                         peb_overwrite.py — the payload the tests fire at the detector
  sysmon/                      minimal Sysmon config (EID 1 and 25)
  BAO_CAO_KY_THUAT.md          technical report (Vietnamese)
```

## Status

- Detector: true positives reproduced end to end on the real technique (`L1_MISMATCH`, `L1_LENGTH_TRUNCATED`,
  `L2_REMOTE_WRITE_EARLY`/`L2_REMOTE_WRITE`, `L2_SUSPENDED_START`), and zero false positives in the benign-activity
  self-check. Verified on Windows 11 build 26200 only; Windows 10 untested.
- Known limits are listed in the report (§11), including the one that matters most: a spoofer that restores the original
  string before every PEB read defeats Layer 1 — which is why sampling is randomized and the other layers exist.

## License

No license file yet. Add one (MIT/Apache-2.0 are the usual choices for tooling like this) before publishing if you want
others to reuse the code.
