# ArgumentSpoofingHook

This project is intended for educational and research purposes only. Use it only with data you own or are explicitly authorized to access.

Two halves of one study of **MITRE ATT&CK T1564.010 — Process Argument Spoofing** on Windows x64:

| Part | What it is | Language / stack |
|---|---|---|
| [`ArgumentSpoofingHook/`](ArgumentSpoofingHook) | Working PoC of the technique: rewrites `GetCommandLineW/A` and CRT `argv` inside a process (spawn-suspended or live attach) while the PEB keeps a different | C++ / MSVC v143 |
| [`Detector/`](Detector) | Independent 4-layer **detector** for that technique: ETW sessions + read-only PEB sampling, weighted signal fusion, JSONL alerts, lab payload that produces real true positives | Python 3.12 |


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

## Background story
Argument spoofing is a long-established technique, which is defined in [MITRE](https://attack.mitre.org/techniques/T1564/010/). A common approach is to modify the information within the process's PEB (Process Environment Block) so that any attempt to retrieve the command line yields a spoofed value.
In addition, certain concealment techniques—such as restoring the original state after reading, or modifying the command-line length value within the PEB—can be employed; however, none of these methods are effective against monitoring tools like Process Explorer or System Informer.

I tried using AI to code a detector in Python, and it was able to identify instances of argument spoofing—which I had reconstructed based on techniques shared in various online blog posts—even though those posts also incorporated additional obfuscation methods.

Spoofing and concealment techniques often center on the PEB, which does not seem like an ideal approach. Consequently, I have considered an alternative method. I decided to write a simple program and reverse-engineer it to observe how its arguments are loaded. My program will retrieve arguments via `main`, `wmain`, `WinMain`, and the two APIs `GetCommandLineA`/`W`.

After some investigation and debugging, I discovered that `GetCommandLineW` returns a pointer directly to the command line within the PEB, whereas `GetCommandLineA` returns a pointer to an ANSI command line—which is converted from the command line retrieved from the PEB during the initialization phase. Therefore, by hooking or patching the two APIs `GetCommandLineA` and `GetCommandLineW`, it is possible to spoof the arguments during the process's execution.

![Pointer cached for GetCommandlineA\W API in kernelbase.dll](imgs/init_getcommandline.png)

The process of obtaining arguments for `main`, `wmain`, or `WinMain` is configured via `_configure_wide_argv` / `_configure_narrow_argv`, which are called during startup in `__scrt_common_main_seh`. I observe that during this initialization phase, the process parses data from the `_wcmdln`/`_acmdln` pointers—located in the `.data` section of `ucrtbase`—to pass it into `main` and proceed with the program's execution. Therefore, the process must be spawned in a suspended state. At this point, the `__scrt_common_main_seh` function has not yet been called; we then force the process to load the necessary DLLs—such as `ucrtbase.dll`, `kernel32.dll`, `kernelbase.dll`, and `ntdll.dll`—and subsequently patch the `_wcmdln` and `_acmdln` values. This ensures that when arguments are passed to the `main` function during the execution of `__scrt_common_main_seh`, the spoofed values ​​are retrieved instead.

![Init argument for __scrt_common_main_seh call in ucrtbase.dll](imgs/init_main_wmain_winmain.png)

---> Finally, to perform argument spoofing without being detected by monitoring tools—such as Process Explorer, System Informer, or various event-logging and tracking utilities—I will focus on hooking and patching. Specifically, I will target the `GetCommandLineA/W` APIs and the `_wcmdln`/`_acmdln` pointers, as these represent the most common and convenient methods for a program to read its arguments.

## POC
In this POC, I will launch Process Explorer, System Informer, and the previously deployed Detector to examine capabilities related to argument spoofing and concealment. The `spawn` and `attach` functions of the Argument Spoofing Hook will be examined.

### Spawn
We will use Notepad.exe for testing; as we know, Notepad.exe can accept a specified file path to open any file. I will use Notepad.exe to open a file named "key.txt," while simultaneously spoofing the information reported to monitoring tools to make it appear as though a file named "fake.txt" is being opened.

```
ArgumentSpoofingHook.exe spawn --exe "C:\Windows\System32\notepad.exe" --visible "C:\Windows\System32\notepad.exe D:\fake_folder\fake.txt" --spoof "C:\Windows\System32\notepad.exe C:\Users\lab\Downloads\key.txt"
```

The results show that I was able to open the intended target file, but neither the logs nor the monitoring tools detected the original arguments or any anomalies.

![POC with spawn notepad.exe](imgs/poc_notepad_exe.png)

Notepad uses GetCommandLineW to retrieve and parse arguments; to test the remaining scenarios, I wrote a simple program that calls GetCommandLineA/W and retrieves arguments via main/wmain.

```
ArgumentSpoofingHook.exe spawn --exe "SampleProcessMain.exe" --visible "SampleProcessMain.exe This is fake args" --spoof "SampleProcessMain.exe This is real args"

ArgumentSpoofingHook.exe spawn --exe "SampleProcessWMain.exe" --visible "SampleProcessMain.exe IGotGold faker" --spoof "SampleProcessMain.exe REALDiamond good"
```

The result still works well with both main and wmain, just as I intended, and it effectively hides the arguments.

![POC with spawn SampleProcessMain.exe](imgs/poc_samplemain.png)

### Attach
The Attach feature will be tested by hooking or patching the `GetCommandLineA/W` APIs within a target process. Subsequently, remote code injection and remote code execution will be performed to verify the functionality.

```
ArgumentSpoofingHook.exe attach --pid <PID> --spoof "C:\app.exe --real_arguments"
```

![POC with spawn snipping tool](imgs/poc_attach.png)


