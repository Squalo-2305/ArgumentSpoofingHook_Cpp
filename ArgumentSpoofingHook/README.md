# ArgumentSpoofingHook — process command-line spoofing PoC (Windows x64)

Spoofs what a process believes its command line is: `GetCommandLineW/A` and the CRT
`_wcmdln`/`_acmdln` (so `argv`/`argc`/`WinMain` see the new string), while the PEB — what Task
Manager, WMI and `PEB->ProcessParameters` readers see — keeps the visible command line. No DLL, no
file dropped into the target.

> Companion project: [`../Detector`](../Detector) is a 4-layer detection for exactly this technique.
> Run this only on processes you own, in a lab VM.

Two modes only:

1. `spawn`  - create the process suspended, patch it, resume, done.
2. `attach` - patch a running process, run remote code that shows the patched
   `GetCommandLineW/A` in a MessageBox, then restore, done.

## Usage

```
ArgumentSpoofingHook.exe spawn  --exe <path> [--visible "<cmdline>"] --spoof "<cmdline>"
                                [--argv "<cmdline>"] [--timeout <ms>]

ArgumentSpoofingHook.exe attach --pid <pid> --spoof "<cmdline>"
                                [--argv "<cmdline>"] [--timeout <ms>] [--box-timeout <ms>]
```

| Flag | Meaning |
|---|---|
| `--exe <path>` | (spawn) executable to create |
| `--visible <cmd>` | (spawn) command line placed in the PEB, i.e. what Task Manager/WMI sees; default `"<exe>"` |
| `--spoof <cmd>` | string returned by `GetCommandLineW/A` after patching (required) |
| `--argv <cmd>` | string written to `_wcmdln`/`_acmdln` so the CRT parses it into argv; default = `--spoof` |
| `--pid <pid>` | (attach) target process id |
| `--timeout <ms>` | how long to wait for modules/loader inside the target, default 15000 |
| `--box-timeout <ms>` | (attach) how long to wait for the MessageBox, default 15000 |

Examples:

```
ArgumentSpoofingHook.exe spawn --exe C:\app.exe --visible "C:\app.exe --fake" --spoof "C:\app.exe --real"
ArgumentSpoofingHook.exe attach --pid 4321 --spoof "C:\app.exe --real"
```

## How it works

- **`GetCommandLineW/A`**: the tool overwrites the pointer cache inside `kernelbase.dll`
  `.data` (both getters are `mov rax,[rip+X]; ret`, `X` points at the cached string
  pointer). No code patching, so it also works against a running process. If the
  kernelbase build does not match the byte pattern, or the W/A cache contents do not
  agree, it falls back to hooking the first five bytes of each export with a
  `mov rax, imm64; ret` stub allocated near the target so `jmp rel32` can reach it.
- **`_wcmdln` / `_acmdln`** (ucrtbase): overwritten through `__p__wcmdln`/`__p__acmdln`. When `--argv` equals `--spoof` (the default) the strings already written for `GetCommandLineW/A` are reused, so only the two pointer stores are added.
  On the spawn path this happens before `ResumeThread`, so
  `_configure_{narrow,wide}_argv` parses the spoofed string and `main`/`wmain`/`WinMain`
  receive spoofed arguments. On the attach path only later readers observe it.
- **Restore state lives in the tool, not in the target.** `PatchState` keeps the
  original cache pointers / code bytes, the `_wcmdln`/`_acmdln` pointers and the
  addresses of the spoofed strings. `restore` runs in the same invocation, so nothing
  has to be written into the target and no executable page is allocated unless the
  code-hook fallback is actually used. Only one small read/write region (the spoofed
  strings) is allocated in the target; it is intentionally never freed because the
  application may have cached the pointer returned by `GetCommandLineW/A`.
- **No RWX pages**: every executable page (loader-init stub, fallback stubs, remote
  MessageBox code) is allocated as `PAGE_READWRITE`, filled, then flipped to
  `PAGE_EXECUTE_READ`. The cache path executes no new code at all.
- **No spawn race**: a `CREATE_SUSPENDED` process has not run loader initialization yet,
  so the tool runs a one-byte `ret` remote thread to complete it (kernel32, kernelbase,
  ucrtbase mapped) while the main thread stays suspended; patches are applied before
  `ResumeThread`.

## What each view sees

| View | `spawn` | `attach` |
|---|---|---|
| `GetCommandLineW/A` | `--spoof` | `--spoof` (while patched) |
| `main`/`wmain` argc/argv | parsed from `--argv` | unchanged (delivered before patching) |
| `WinMain` `lpCmdLine` | parsed from `--argv` | unchanged |
| `_wcmdln` / `_acmdln` | `--argv` | `--argv` (while patched) |
| PEB / WMI / Task Manager | `--visible` | unchanged |

Code that reads `PEB->ProcessParameters` directly always sees the real command line
(`--visible` on the spawn path).

## Layout

| File | Purpose |
|---|---|
| `main.cpp` | CLI parsing, the two flows |
| `process_target.h/.cpp` | open/spawn/resume/terminate target, loader init, bitness check |
| `module_utils.h/.cpp` | module lookup, RVA export resolution, `LoadLibraryW` injection |
| `remote_memory.h/.cpp` | remote allocations, string/pointer read/write, near allocation |
| `code_patch.h/.cpp` | stub builder, jmp patch/restore, getter byte-pattern decoding |
| `command_line_patch.h/.cpp` | install/remove patches, `'ASHK'` record |
| `remote_messagebox.h/.cpp` | remote code showing `GetCommandLineW/A` in MessageBox |
| `win_error.h/.cpp` | last-error text helpers |

## Build

Visual Studio 2022 (v143 toolset), x64:

```
msbuild ArgumentSpoofingHook.vcxproj /p:Configuration=Release /p:Platform=x64
```

or open `../ArgumentSpoofingHook.sln` and build. Output:
`x64\Release\ArgumentSpoofingHook.exe` (build folders are git-ignored).
