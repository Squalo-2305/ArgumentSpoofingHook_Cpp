#pragma once

#include <windows.h>

#include <cstdint>
#include <string>

#include "process_target.h"

namespace argspoof {

// Everything the tool needs to undo a patch. Kept in the tool's memory: the restore
// always happens in the same run, so no state has to live inside the target.
struct PatchState
{
    bool cacheMode = false;        // true: kernelbase .data cache patch, false: code hook
    bool argvPatched = false;      // _wcmdln/_acmdln were redirected

    uintptr_t targetW = 0;         // GetCommandLineW export address in the target
    uintptr_t targetA = 0;         // GetCommandLineA export address
    uint8_t originalBytesW[5]{};   // first five bytes before patching (code hook only)
    uint8_t originalBytesA[5]{};

    uintptr_t cacheSlotW = 0;      // address of the cached W pointer (cache mode only)
    uintptr_t cacheSlotA = 0;
    uintptr_t originalCacheW = 0;
    uintptr_t originalCacheA = 0;

    uintptr_t wcmdlnVar = 0;       // _wcmdln / _acmdln variable addresses (ucrtbase)
    uintptr_t acmdlnVar = 0;
    uintptr_t originalWcmdln = 0;
    uintptr_t originalAcmdln = 0;

    // Spoofed strings in the target. They stay allocated: the application may have
    // cached the pointer returned by GetCommandLineW/A, so freeing them could leave
    // a dangling pointer behind.
    uintptr_t stringW = 0;
    uintptr_t stringA = 0;

    // Extra strings for argv, only allocated when --argv differs from --spoof.
    // Zero means _wcmdln/_acmdln share stringW/stringA.
    uintptr_t argvStringW = 0;
    uintptr_t argvStringA = 0;
};

struct PatchReport
{
    bool patched = false;
    bool resumedEarly = false;   // main thread had to be resumed before patching finished
    bool cacheMode = false;      // kernelbase .data cache patch used (otherwise code hook)
    bool argvPatched = false;    // _wcmdln/_acmdln were redirected
    DWORD pid = 0;
    std::wstring error;
    std::wstring argvError;      // why the argv patch was skipped (not fatal)
};

// Patch GetCommandLineW/A to return `spoofedCommandLine`.
// When `spoofedArgv` is not empty the tool also redirects _wcmdln/_acmdln so the
// CRT parses the spoofed string into argv for main/wmain/WinMain.
bool InstallPatches(
    TargetProcess& target,
    const std::wstring& spoofedCommandLine,
    const std::wstring& spoofedArgv,
    DWORD timeoutMs,
    PatchState* state,
    PatchReport* report);

struct RestoreReport
{
    bool restored = false;
    DWORD pid = 0;
    bool cmdlineRestored = false;
    bool argvRestored = false;
    std::wstring error;
};

// Restore everything recorded in `state` (same run only).
bool RemovePatches(const TargetProcess& target, const PatchState& state, RestoreReport* report);

} // namespace argspoof
