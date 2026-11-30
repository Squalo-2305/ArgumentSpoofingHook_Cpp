#pragma once

#include <windows.h>

#include <string>

namespace argspoof {

struct TargetProcess
{
    HANDLE process = nullptr;
    HANDLE mainThread = nullptr;   // set only when the tool spawned it
    DWORD pid = 0;
    bool spawned = false;
};

// Open a running process for patching.
bool OpenTargetByPid(DWORD pid, TargetProcess* out);

// Create the process suspended with `visibleCommandLine` (the PEB command line).
bool SpawnSuspendedTarget(
    const std::wstring& exePath,
    const std::wstring& visibleCommandLine,
    TargetProcess* out);

bool ResumeTarget(const TargetProcess& target);
void TerminateTarget(const TargetProcess& target);
void CloseTarget(TargetProcess& target);

// A CREATE_SUSPENDED process has not run loader initialization yet, so kernel32,
// kernelbase and ucrtbase are not mapped. A one-byte "ret" remote thread runs the
// loader initialization to completion while the main thread stays suspended.
bool ForceLoaderInit(const TargetProcess& target);

// Patch offsets and stubs are only valid when the target has the tool's bitness.
bool EnsureSameBitness(HANDLE process);

using NtProcessControlFn = LONG(NTAPI*)(HANDLE);

// NtSuspendProcess / NtResumeProcess lookup (nullptr when unavailable).
NtProcessControlFn ResolveNtProcessControl(const char* name);

} // namespace argspoof
