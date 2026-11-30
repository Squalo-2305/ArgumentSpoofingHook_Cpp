// ArgumentSpoofingHook - spoof command line / argv inside a Windows x64 process.
//
//   spawn : spawn the process suspended -> patch -> resume -> done
//   attach: patch a running process -> remote MessageBox -> restore -> done
//
//   ArgumentSpoofingHook.exe spawn  --exe <path> [--visible "<cmdline>"] --spoof "<cmdline>" [--argv "<cmdline>"] [--timeout <ms>]
//   ArgumentSpoofingHook.exe attach --pid <pid> --spoof "<cmdline>" [--argv "<cmdline>"] [--timeout <ms>] [--box-timeout <ms>]

#include "command_line_patch.h"
#include "process_target.h"
#include "remote_messagebox.h"
#include "win_error.h"

#include <cstdio>
#include <cstdlib>
#include <string>

namespace {

enum class Mode
{
    None,
    Spawn,
    Attach
};

struct Options
{
    Mode mode = Mode::None;
    DWORD pid = 0;
    std::wstring exePath;
    std::wstring visibleCommandLine;
    std::wstring spoofedCommandLine;
    std::wstring spoofedArgv;
    DWORD timeoutMs = 15000;
    DWORD boxTimeoutMs = 15000;
};

void PrintUsage()
{
    std::fwprintf(
        stderr,
        L"ArgumentSpoofingHook - spoof command line / argv inside a Windows x64 process\n"
        L"\n"
        L"  spawn  --exe <path>       spawn the process suspended, then patch it\n"
        L"         [--visible <cmd>]  command line used to create the process (default \"<exe>\")\n"
        L"         --spoof <cmd>      string returned by GetCommandLineW/A after patching\n"
        L"         [--argv <cmd>]     string written to _wcmdln/_acmdln so the CRT parses it (default = --spoof)\n"
        L"\n"
        L"  attach --pid <pid>        patch a running process\n"
        L"         --spoof <cmd>      string returned by GetCommandLineW/A after patching\n"
        L"         [--argv <cmd>]     string written to _wcmdln/_acmdln (default = --spoof)\n"
        L"         [--box-timeout ms] how long to wait for the MessageBox (default 15000)\n"
        L"\n"
        L"  --timeout <ms>            how long to wait for modules/loader inside the target (default 15000)\n"
        L"  -h, --help                show this help\n"
        L"\n"
        L"Examples:\n"
        L"  ArgumentSpoofingHook.exe spawn --exe C:\\app.exe --visible \"C:\\app.exe --fake\" --spoof \"C:\\app.exe --real\"\n"
        L"  ArgumentSpoofingHook.exe attach --pid 1234 --spoof \"C:\\app.exe --real\"\n");
}

bool ParseUInt32(const std::wstring& text, DWORD* out)
{
    if (text.empty())
    {
        return false;
    }

    wchar_t* end = nullptr;
    const unsigned long long value = wcstoull(text.c_str(), &end, 10);
    if (end == nullptr || *end != L'\0' || value == 0 || value > 0xFFFFFFFFull)
    {
        return false;
    }

    *out = static_cast<DWORD>(value);
    return true;
}

bool ParseArguments(int argc, wchar_t** argv, Options* opt, bool* wantHelp)
{
    if (argc < 2)
    {
        return false;
    }

    const std::wstring mode = argv[1];
    if (mode == L"-h" || mode == L"--help")
    {
        *wantHelp = true;
        return true;
    }

    if (mode == L"spawn")
    {
        opt->mode = Mode::Spawn;
    }
    else if (mode == L"attach")
    {
        opt->mode = Mode::Attach;
    }
    else
    {
        std::fwprintf(stderr, L"error: unknown mode: %ls\n", mode.c_str());
        return false;
    }

    for (int i = 2; i < argc; ++i)
    {
        const std::wstring flag = argv[i];
        std::wstring value;

        const auto takeValue = [&]() -> bool
        {
            if (i + 1 >= argc)
            {
                std::fwprintf(stderr, L"error: missing value for %ls\n", flag.c_str());
                return false;
            }

            value = argv[++i];
            return true;
        };

        if (flag == L"--exe")
        {
            if (!takeValue())
            {
                return false;
            }

            opt->exePath = value;
            continue;
        }

        if (flag == L"--pid")
        {
            if (!takeValue())
            {
                return false;
            }

            if (!ParseUInt32(value, &opt->pid))
            {
                std::fwprintf(stderr, L"error: invalid --pid: %ls\n", value.c_str());
                return false;
            }

            continue;
        }

        if (flag == L"--visible")
        {
            if (!takeValue())
            {
                return false;
            }

            opt->visibleCommandLine = value;
            continue;
        }

        if (flag == L"--spoof")
        {
            if (!takeValue())
            {
                return false;
            }

            opt->spoofedCommandLine = value;
            continue;
        }

        if (flag == L"--argv")
        {
            if (!takeValue())
            {
                return false;
            }

            opt->spoofedArgv = value;
            continue;
        }

        if (flag == L"--timeout")
        {
            if (!takeValue())
            {
                return false;
            }

            if (!ParseUInt32(value, &opt->timeoutMs))
            {
                std::fwprintf(stderr, L"error: invalid --timeout: %ls\n", value.c_str());
                return false;
            }

            continue;
        }

        if (flag == L"--box-timeout")
        {
            if (!takeValue())
            {
                return false;
            }

            if (!ParseUInt32(value, &opt->boxTimeoutMs))
            {
                std::fwprintf(stderr, L"error: invalid --box-timeout: %ls\n", value.c_str());
                return false;
            }

            continue;
        }

        std::fwprintf(stderr, L"error: unsupported argument: %ls\n", flag.c_str());
        return false;
    }

    if (opt->spoofedCommandLine.empty())
    {
        std::fwprintf(stderr, L"error: --spoof \"<command line>\" is required\n");
        return false;
    }

    if (opt->spoofedArgv.empty())
    {
        opt->spoofedArgv = opt->spoofedCommandLine;
    }

    if (opt->mode == Mode::Spawn)
    {
        if (opt->exePath.empty())
        {
            std::fwprintf(stderr, L"error: spawn mode requires --exe <path>\n");
            return false;
        }

        if (opt->pid != 0)
        {
            std::fwprintf(stderr, L"error: spawn mode does not accept --pid\n");
            return false;
        }

        if (opt->visibleCommandLine.empty())
        {
            opt->visibleCommandLine = L"\"" + opt->exePath + L"\"";
        }
    }
    else
    {
        if (opt->pid == 0)
        {
            std::fwprintf(stderr, L"error: attach mode requires --pid <pid>\n");
            return false;
        }

        if (!opt->exePath.empty() || !opt->visibleCommandLine.empty())
        {
            std::fwprintf(stderr, L"error: attach mode does not accept --exe/--visible\n");
            return false;
        }
    }

    return true;
}

// spawn: create suspended -> patch -> resume -> done.
int RunSpawn(const Options& opt)
{
    argspoof::TargetProcess target;
    if (!argspoof::SpawnSuspendedTarget(opt.exePath, opt.visibleCommandLine, &target))
    {
        std::fwprintf(stderr, L"error: spawn failed: %ls\n", argspoof::LastErrorText().c_str());
        return 1;
    }

    argspoof::PatchState patchState;
    argspoof::PatchReport patch;
    const bool patched = argspoof::InstallPatches(
        target, opt.spoofedCommandLine, opt.spoofedArgv, opt.timeoutMs, &patchState, &patch);

    if (!patched)
    {
        std::fwprintf(stderr, L"error: patch failed: %ls\n", patch.error.c_str());
        argspoof::TerminateTarget(target);
        argspoof::CloseTarget(target);
        return 1;
    }

    if (!patch.resumedEarly && !argspoof::ResumeTarget(target))
    {
        std::fwprintf(stderr, L"error: resume failed: %ls\n", argspoof::LastErrorText().c_str());
        argspoof::TerminateTarget(target);
        argspoof::CloseTarget(target);
        return 1;
    }

    std::wprintf(
        L"[+] spawned and patched PID %lu\n"
        L"    mode              : %ls\n"
        L"    visible (PEB)     : %ls\n"
        L"    GetCommandLine*   : %ls\n"
        L"    argv (CRT)        : %ls\n",
        patch.pid,
        patch.cacheMode ? L"kernelbase .data cache" : L"code hook (fallback)",
        opt.visibleCommandLine.c_str(),
        opt.spoofedCommandLine.c_str(),
        patch.argvPatched ? opt.spoofedArgv.c_str() : L"not patched");

    if (!patch.argvError.empty())
    {
        std::fwprintf(stderr, L"[!] argv patch skipped: %ls\n", patch.argvError.c_str());
    }

    argspoof::CloseTarget(target);
    return 0;
}

// attach: patch -> remote MessageBox -> restore -> done.
int RunAttach(const Options& opt)
{
    argspoof::TargetProcess target;
    if (!argspoof::OpenTargetByPid(opt.pid, &target))
    {
        std::fwprintf(stderr, L"error: open process failed: %ls\n", argspoof::LastErrorText().c_str());
        return 1;
    }

    argspoof::PatchState patchState;
    argspoof::PatchReport patch;
    const bool patched = argspoof::InstallPatches(
        target, opt.spoofedCommandLine, opt.spoofedArgv, opt.timeoutMs, &patchState, &patch);

    if (!patched)
    {
        std::fwprintf(stderr, L"error: patch failed: %ls\n", patch.error.c_str());
        argspoof::CloseTarget(target);
        return 1;
    }

    std::wprintf(
        L"[+] attached and patched PID %lu (mode: %ls)\n",
        patch.pid,
        patch.cacheMode ? L"kernelbase .data cache" : L"code hook (fallback)");

    if (!patch.argvError.empty())
    {
        std::fwprintf(stderr, L"[!] argv patch skipped: %ls\n", patch.argvError.c_str());
    }

    argspoof::MessageBoxReport box;
    const bool shown = argspoof::ShowCommandLineMessageBox(target, opt.boxTimeoutMs, &box);
    if (shown)
    {
        std::wprintf(L"[+] remote MessageBox: %ls\n", box.caption.c_str());
    }
    else
    {
        std::fwprintf(stderr, L"[!] MessageBox failed: %ls\n", box.error.c_str());
    }

    argspoof::RestoreReport restore;
    const bool restored = argspoof::RemovePatches(target, patchState, &restore);
    argspoof::CloseTarget(target);

    if (!restored)
    {
        std::fwprintf(stderr, L"error: restore failed: %ls\n", restore.error.c_str());
        return 1;
    }

    std::wprintf(
        L"[+] restored PID %lu (cmdline=%ls, argv=%ls)\n",
        restore.pid,
        restore.cmdlineRestored ? L"ok" : L"no",
        restore.argvRestored ? L"ok" : L"no");

    return shown ? 0 : 1;
}

} // namespace

int wmain(int argc, wchar_t** argv)
{
    Options opt;
    bool wantHelp = false;

    if (!ParseArguments(argc, argv, &opt, &wantHelp))
    {
        PrintUsage();
        return 2;
    }

    if (wantHelp)
    {
        PrintUsage();
        return 0;
    }

    return (opt.mode == Mode::Spawn) ? RunSpawn(opt) : RunAttach(opt);
}
