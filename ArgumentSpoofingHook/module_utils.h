#pragma once

#include <windows.h>

#include <string>

#include "process_target.h"

namespace argspoof {

// Module base address in `pid` (Toolhelp snapshot), false when not loaded.
bool FindModuleBase(DWORD pid, const wchar_t* moduleName, void** base);

// Poll FindModuleBase until it succeeds or `timeoutMs` elapses.
bool WaitForModule(DWORD pid, const wchar_t* moduleName, DWORD timeoutMs, void** base);

// Resolve an export inside the target: the address is computed from the RVA of the
// module that actually owns the code (kernel32 forwards to kernelbase), mapped onto
// that module's base in the target process.
bool ResolveRemoteExport(
    DWORD pid,
    const wchar_t* moduleName,
    const char* exportName,
    void** remoteAddress,
    std::wstring* resolvedModulePath);

// True when the target page at `address` has execute protection.
bool IsExecutableAddress(HANDLE process, void* address);

// Load a module into the target through a remote LoadLibraryW call when missing.
bool EnsureModuleLoaded(const TargetProcess& target, const wchar_t* moduleName, DWORD timeoutMs);

} // namespace argspoof
