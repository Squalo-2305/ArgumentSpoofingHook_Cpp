# Sample_process

Demo target for the `spawn` mode. It reads its arguments the same way a real
application does and then shows both command lines.

What it does:

1. prints `argc` and every `argv[i]` received by `main` (or `wmain`, `/DUSE_WMAIN`);
2. prints `GetCommandLineW()` / `GetCommandLineA()`;
3. re-parses `GetCommandLineW()` with `CommandLineToArgvW` so the raw API view can be
   compared with the `argv` view;
4. shows two MessageBoxes with the `GetCommandLineW()` and `GetCommandLineA()` text.

## Build

```
Sample_process\build.cmd
```

Produces:

| Binary | Entry | CRT path used |
|---|---|---|
| `SampleProcessMain.exe` | `main` | `_acmdln` -> `_configure_narrow_argv` -> `__argv` |
| `SampleProcessWMain.exe` | `wmain` | `_wcmdln` -> `_configure_wide_argv` -> `__wargv` |

## Demo with the hook tool

From the repository root:

```
ArgumentSpoofingHook\x64\Release\ArgumentSpoofingHook.exe spawn ^
  --exe Sample_process\SampleProcessWMain.exe ^
  --visible "\"Sample_process\SampleProcessWMain.exe\" --visible-flag" ^
  --spoof   "\"Sample_process\SampleProcessWMain.exe\" --spoofed-one two"
```

Expected result:

- console shows `argv[1] = [--spoofed-one]`, `argv[2] = [two]` (from `_wcmdln`);
- `GetCommandLineW()` / `GetCommandLineA()` return the `--spoof` string;
- both MessageBoxes show the `--spoof` string;
- Task Manager / WMI still report the `--visible` command line.

With `--argv` different from `--spoof` the console `argv` and the command line diverge,
which shows that `_wcmdln`/`_acmdln` and `GetCommandLineW/A` are independent sources:

```
ArgumentSpoofingHook\x64\Release\ArgumentSpoofingHook.exe spawn ^
  --exe Sample_process\SampleProcessMain.exe ^
  --visible "\"Sample_process\SampleProcessMain.exe\" --visible-flag" ^
  --spoof   "\"Sample_process\SampleProcessMain.exe\" --spoofed-flag" ^
  --argv    "\"Sample_process\SampleProcessMain.exe\" --argv-flag"
```

Note: the binaries are built with `/MD` (UCRT DLL). With `/MT` (static CRT) the tool
cannot reach `_wcmdln`/`_acmdln`, so the `argv` patch is skipped and only
`GetCommandLineW/A` are spoofed.
