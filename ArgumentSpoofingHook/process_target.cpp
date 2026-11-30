#include "process_target.h"

#include "remote_memory.h"
#include "win_error.h"

#include <cstdint>

namespace argspoof {

bool OpenTargetByPid(DWORD pid, TargetProcess* out)
{
    HANDLE process = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
            PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_SUSPEND_RESUME,
        FALSE,
        pid);

    if (process == nullptr)
    {
        return FailWin32(L"OpenProcess(PID " + std::to_wstring(pid) + L")");
    }

    out->process = process;
    out->pid = pid;
    out->mainThread = nullptr;
    out->spawned = false;
    return true;
}

bool SpawnSuspendedTarget(
    const std::wstring& exePath,
    const std::wstring& visibleCommandLine,
    TargetProcess* out)
{
    std::wstring commandLine = visibleCommandLine;
    if (commandLine.empty())
    {
        return Fail(L"visible command line is empty");
    }

    STARTUPINFOW startupInfo{};
    startupInfo.cb = sizeof(startupInfo);

    PROCESS_INFORMATION processInfo{};
    if (!CreateProcessW(
            exePath.c_str(),
            &commandLine[0],
            nullptr,
            nullptr,
            FALSE,
            CREATE_SUSPENDED,
            nullptr,
            nullptr,
            &startupInfo,
            &processInfo))
    {
        return FailWin32(L"CreateProcessW");
    }

    out->process = processInfo.hProcess;
    out->mainThread = processInfo.hThread;
    out->pid = processInfo.dwProcessId;
    out->spawned = true;
    return true;
}

bool ResumeTarget(const TargetProcess& target)
{
    if (target.mainThread == nullptr)
    {
        return Fail(L"no main thread to resume");
    }

    if (ResumeThread(target.mainThread) == static_cast<DWORD>(-1))
    {
        return FailWin32(L"ResumeThread");
    }

    return true;
}

void TerminateTarget(const TargetProcess& target)
{
    if (target.process != nullptr)
    {
        TerminateProcess(target.process, 0);
    }
}

void CloseTarget(TargetProcess& target)
{
    if (target.mainThread != nullptr)
    {
        CloseHandle(target.mainThread);
    }

    if (target.process != nullptr)
    {
        CloseHandle(target.process);
    }

    target = TargetProcess{};
}

bool ForceLoaderInit(const TargetProcess& target)
{
    // A single "ret" byte is enough: the thread runs the loader initialization
    // (maps kernel32/kernelbase/ucrtbase, runs DllMain) and then exits. The main
    // thread is still suspended, so there is no race with CRT initialization.
    const uint8_t stub[2] = { 0xC3, 0xCC };
    void* remote = WriteRemoteCode(target.process, stub, sizeof(stub));
    if (remote == nullptr)
    {
        return FailWin32(L"VirtualAllocEx(loader-init stub)");
    }

    HANDLE thread = CreateRemoteThread(
        target.process,
        nullptr,
        0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(remote),
        nullptr,
        0,
        nullptr);

    if (thread == nullptr)
    {
        return FailWin32(L"CreateRemoteThread(loader-init)");
    }

    WaitForSingleObject(thread, 10000);
    CloseHandle(thread);
    return true;
}

bool EnsureSameBitness(HANDLE process)
{
    using IsWow64ProcessFn = BOOL(WINAPI*)(HANDLE, PBOOL);

    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    auto isWow64Process = (kernel32 != nullptr)
        ? reinterpret_cast<IsWow64ProcessFn>(GetProcAddress(kernel32, "IsWow64Process"))
        : nullptr;

    if (isWow64Process == nullptr)
    {
        return Fail(L"cannot resolve IsWow64Process");
    }

    BOOL targetIsWow64 = FALSE;
    BOOL selfIsWow64 = FALSE;

    if (!isWow64Process(process, &targetIsWow64) || !isWow64Process(GetCurrentProcess(), &selfIsWow64))
    {
        return FailWin32(L"IsWow64Process");
    }

    if (targetIsWow64 != selfIsWow64)
    {
        return Fail(L"target bitness differs (WOW64 vs x64); only same-architecture targets are supported");
    }

    return true;
}

NtProcessControlFn ResolveNtProcessControl(const char* name)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    return (ntdll != nullptr)
        ? reinterpret_cast<NtProcessControlFn>(GetProcAddress(ntdll, name))
        : nullptr;
}

} // namespace argspoof
