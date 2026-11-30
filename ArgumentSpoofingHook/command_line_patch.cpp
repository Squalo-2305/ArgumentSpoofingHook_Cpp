#include "command_line_patch.h"

#include "code_patch.h"
#include "module_utils.h"
#include "remote_memory.h"
#include "win_error.h"

#include <cstdint>
#include <cstring>
#include <vector>

namespace argspoof {

namespace {

// Resolve the GetCommandLineW/A cache slots and verify they point at the original data.
// Only accepts a byte-pattern and content match, so a different kernelbase build is
// never patched blindly.
bool ResolveCommandLineCaches(
    HANDLE process,
    void* targetW,
    void* targetA,
    uintptr_t* slotW,
    uintptr_t* slotA,
    uintptr_t* pointerW,
    uintptr_t* pointerA,
    std::wstring* error)
{
    if (!ResolvePointerCacheSlot(process, targetW, slotW, error) ||
        !ResolvePointerCacheSlot(process, targetA, slotA, error))
    {
        return false;
    }

    if (!ReadRemoteQword(process, *slotW, pointerW) || *pointerW == 0)
    {
        return Fail(L"GetCommandLineW cache pointer is empty or unreadable");
    }

    if (!ReadRemoteQword(process, *slotA, pointerA) || *pointerA == 0)
    {
        return Fail(L"GetCommandLineA cache pointer is empty or unreadable");
    }

    std::wstring wide;
    if (!ReadRemoteWideText(process, *pointerW, &wide, 4096))
    {
        return Fail(L"cannot read the GetCommandLineW cache string");
    }

    std::string ansi;
    if (!ReadRemoteAnsiText(process, *pointerA, &ansi, 4096))
    {
        return Fail(L"cannot read the GetCommandLineA cache string");
    }

    if (ansi != WideToAnsi(wide))
    {
        return Fail(L"cache A does not match cache W content; refusing to overwrite");
    }

    return true;
}

// __p__wcmdln / __p__acmdln: lea rax,[rip+X]; ret, where X is the _wcmdln/_acmdln variable.
bool ResolveCmdlineGlobals(
    const TargetProcess& target,
    uintptr_t* wcmdlnVar,
    uintptr_t* acmdlnVar,
    std::wstring* error)
{
    void* accessorW = nullptr;
    void* accessorA = nullptr;
    std::wstring modulePath;
    if (!ResolveRemoteExport(target.pid, L"ucrtbase.dll", "__p__wcmdln", &accessorW, &modulePath) ||
        !ResolveRemoteExport(target.pid, L"ucrtbase.dll", "__p__acmdln", &accessorA, &modulePath))
    {
        *error = LastErrorText();
        return false;
    }

    return ResolveReturnedVariable(target.process, accessorW, wcmdlnVar, error) &&
           ResolveReturnedVariable(target.process, accessorA, acmdlnVar, error);
}

// Wait for kernel32/base to be mapped; on the spawn path the loader init is forced by
// the caller, so a missing module means the remote thread trick did not work and the
// main thread has to be resumed (patching may race with CRT startup).
bool WaitForKernelModules(TargetProcess& target, DWORD timeoutMs, bool* resumedEarly)
{
    void* kernel32Base = nullptr;
    const DWORD spawnTimeout = 3000;
    if (WaitForModule(target.pid, L"kernel32.dll", target.spawned ? spawnTimeout : timeoutMs, &kernel32Base))
    {
        return true;
    }

    if (!target.spawned)
    {
        return Fail(L"kernel32.dll is not loaded in the target");
    }

    if (!ResumeTarget(target))
    {
        return false;
    }

    *resumedEarly = true;
    if (!WaitForModule(target.pid, L"kernel32.dll", timeoutMs, &kernel32Base))
    {
        return Fail(L"kernel32.dll is not loaded in the target");
    }

    return true;
}

// One small read/write region holds both spoofed strings; only when the code-hook
// fallback is used does the tool also allocate an executable page (stubs need to be
// within jmp rel32 range).
bool WriteSpoofedStrings(
    HANDLE process,
    const std::wstring& spoofedCommandLine,
    uintptr_t* stringW,
    uintptr_t* stringA)
{
    const std::string ansiText = WideToAnsi(spoofedCommandLine);
    if (ansiText.empty())
    {
        return Fail(L"cannot convert the spoofed command line to ANSI");
    }

    const size_t wideBytes = (spoofedCommandLine.size() + 1) * sizeof(wchar_t);
    const size_t ansiBytes = ansiText.size() + 1;
    const size_t totalBytes = wideBytes + ansiBytes;

    void* region = VirtualAllocEx(
        process, nullptr, totalBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (region == nullptr)
    {
        return FailWin32(L"VirtualAllocEx(spoofed strings)");
    }

    auto* base = static_cast<uint8_t*>(region);
    if (!WriteProcessMemory(
            process, base, spoofedCommandLine.c_str(), wideBytes, nullptr) ||
        !WriteProcessMemory(process, base + wideBytes, ansiText.c_str(), ansiBytes, nullptr))
    {
        VirtualFreeEx(process, region, 0, MEM_RELEASE);
        return FailWin32(L"WriteProcessMemory(spoofed strings)");
    }

    *stringW = reinterpret_cast<uintptr_t>(region);
    *stringA = reinterpret_cast<uintptr_t>(base + wideBytes);
    return true;
}

// Fallback code hook: one executable page close to the target holding both stubs.
bool WriteFallbackStubs(
    HANDLE process,
    void* targetW,
    uintptr_t stringW,
    uintptr_t stringA,
    uintptr_t* stubPage)
{
    void* page = AllocNear(process, targetW, 0x1000);
    if (page == nullptr)
    {
        return Fail(L"cannot allocate a stub page near the target");
    }

    auto* base = static_cast<uint8_t*>(page);
    const std::vector<uint8_t> stubW = BuildReturnPointerStub(reinterpret_cast<void*>(stringW));
    const std::vector<uint8_t> stubA = BuildReturnPointerStub(reinterpret_cast<void*>(stringA));

    if (!WriteProcessMemory(process, base, stubW.data(), stubW.size(), nullptr) ||
        !WriteProcessMemory(process, base + 0x10, stubA.data(), stubA.size(), nullptr) ||
        !MakeRemoteExecutable(process, page, 0x1000))
    {
        VirtualFreeEx(process, page, 0, MEM_RELEASE);
        return FailWin32(L"WriteProcessMemory(stubs)");
    }

    *stubPage = reinterpret_cast<uintptr_t>(page);
    return true;
}

} // namespace

bool InstallPatches(
    TargetProcess& target,
    const std::wstring& spoofedCommandLine,
    const std::wstring& spoofedArgv,
    DWORD timeoutMs,
    PatchState* state,
    PatchReport* report)
{
    report->pid = target.pid;
    report->error.clear();
    report->argvError.clear();
    *state = PatchState{};

    if (!EnsureSameBitness(target.process))
    {
        report->error = LastErrorText();
        return false;
    }

    if (target.spawned && !ForceLoaderInit(target))
    {
        report->error = LastErrorText();
        return false;
    }

    if (!WaitForKernelModules(target, timeoutMs, &report->resumedEarly))
    {
        report->error = LastErrorText();
        return false;
    }

    void* targetW = nullptr;
    void* targetA = nullptr;
    std::wstring modulePath;
    if (!ResolveRemoteExport(target.pid, L"kernelbase.dll", "GetCommandLineW", &targetW, &modulePath) ||
        !ResolveRemoteExport(target.pid, L"kernelbase.dll", "GetCommandLineA", &targetA, &modulePath))
    {
        report->error = LastErrorText();
        return false;
    }

    if (!IsExecutableAddress(target.process, targetW) || !IsExecutableAddress(target.process, targetA))
    {
        report->error = L"GetCommandLineW/A are not executable code in the target";
        return false;
    }

    uint8_t headW[5]{};
    uint8_t headA[5]{};
    SIZE_T read = 0;
    if (!ReadProcessMemory(target.process, targetW, headW, sizeof(headW), &read) || read != sizeof(headW) ||
        !ReadProcessMemory(target.process, targetA, headA, sizeof(headA), &read) || read != sizeof(headA))
    {
        report->error = L"ReadProcessMemory(export): " + Win32ErrorText(GetLastError());
        return false;
    }

    if (headW[0] == 0xE9 || headA[0] == 0xE9)
    {
        report->error = L"GetCommandLineW/A are already hooked";
        return false;
    }

    state->targetW = reinterpret_cast<uintptr_t>(targetW);
    state->targetA = reinterpret_cast<uintptr_t>(targetA);
    std::memcpy(state->originalBytesW, headW, sizeof(state->originalBytesW));
    std::memcpy(state->originalBytesA, headA, sizeof(state->originalBytesA));

    if (!WriteSpoofedStrings(target.process, spoofedCommandLine, &state->stringW, &state->stringA))
    {
        report->error = LastErrorText();
        return false;
    }

    // argv: redirect _wcmdln/_acmdln (ucrtbase) so the CRT parses the spoofed string.
    if (!spoofedArgv.empty())
    {
        std::wstring argvError;
        void* ucrtBase = nullptr;
        if (!WaitForModule(target.pid, L"ucrtbase.dll", 3000, &ucrtBase))
        {
            report->argvError = L"ucrtbase.dll is not loaded (static CRT?)";
        }
        else if (!ResolveCmdlineGlobals(
                     target, &state->wcmdlnVar, &state->acmdlnVar, &argvError))
        {
            report->argvError = argvError;
        }
        else if (!ReadRemoteQword(target.process, state->wcmdlnVar, &state->originalWcmdln) ||
                 !ReadRemoteQword(target.process, state->acmdlnVar, &state->originalAcmdln))
        {
            report->argvError = L"cannot read the current _wcmdln/_acmdln pointers";
        }
        else
        {
            // Reuse the strings already written for GetCommandLineW/A when argv carries
            // the same text (the common case): only the two pointer stores remain.
            uintptr_t argvW = state->stringW;
            uintptr_t argvA = state->stringA;
            if (spoofedArgv != spoofedCommandLine)
            {
                void* argvWRemote = WriteRemoteWideString(target.process, spoofedArgv);
                void* argvARemote = WriteRemoteAnsiString(target.process, spoofedArgv);
                if (argvWRemote == nullptr || argvARemote == nullptr)
                {
                    report->argvError = L"cannot write the spoofed argv strings into the target";
                    argvW = 0;
                    argvA = 0;
                }
                else
                {
                    argvW = reinterpret_cast<uintptr_t>(argvWRemote);
                    argvA = reinterpret_cast<uintptr_t>(argvARemote);
                    state->argvStringW = argvW;
                    state->argvStringA = argvA;
                }
            }

            if (argvW == 0 || argvA == 0)
            {
                // Already reported above.
            }
            else if (!WriteRemoteQword(target.process, state->wcmdlnVar, argvW, L"_wcmdln") ||
                     !WriteRemoteQword(target.process, state->acmdlnVar, argvA, L"_acmdln"))
            {
                report->argvError = L"cannot overwrite the _wcmdln/_acmdln pointers";
                WriteRemoteQword(
                    target.process, state->wcmdlnVar, state->originalWcmdln, L"restore _wcmdln");
                WriteRemoteQword(
                    target.process, state->acmdlnVar, state->originalAcmdln, L"restore _acmdln");
            }
            else
            {
                state->argvPatched = true;
            }
        }
    }

    // Preferred path: overwrite the kernelbase .data cache pointer. No executable
    // memory and no code patching, so it also works against a running process.
    uintptr_t slotW = 0;
    uintptr_t slotA = 0;
    uintptr_t cacheW = 0;
    uintptr_t cacheA = 0;
    std::wstring cacheError;
    const bool cacheReady = ResolveCommandLineCaches(
        target.process, targetW, targetA, &slotW, &slotA, &cacheW, &cacheA, &cacheError);

    uintptr_t stubPage = 0;
    if (!cacheReady && !WriteFallbackStubs(target.process, targetW, state->stringW, state->stringA, &stubPage))
    {
        report->error = LastErrorText() + L" (cache: " + cacheError + L")";
        return false;
    }

    state->cacheMode = cacheReady;
    state->cacheSlotW = slotW;
    state->cacheSlotA = slotA;
    state->originalCacheW = cacheW;
    state->originalCacheA = cacheA;

    const bool needSuspend = !target.spawned || report->resumedEarly;
    NtProcessControlFn suspendFn = needSuspend ? ResolveNtProcessControl("NtSuspendProcess") : nullptr;
    NtProcessControlFn resumeFn = needSuspend ? ResolveNtProcessControl("NtResumeProcess") : nullptr;
    const bool suspended = (suspendFn != nullptr) && (suspendFn(target.process) == 0);

    bool ok = false;
    if (cacheReady)
    {
        ok = WriteRemoteQword(
                 target.process, slotW, state->stringW, L"cache GetCommandLineW") &&
             WriteRemoteQword(
                 target.process, slotA, state->stringA, L"cache GetCommandLineA");

        if (!ok)
        {
            report->error = L"kernelbase cache patch failed: " + LastErrorText();
            WriteRemoteQword(target.process, slotW, cacheW, L"restore cache W");
            WriteRemoteQword(target.process, slotA, cacheA, L"restore cache A");
        }
    }
    else
    {
        std::wstring patchError;
        ok = PatchJump(target.process, targetW, reinterpret_cast<void*>(stubPage), &patchError);
        if (!ok)
        {
            report->error = L"GetCommandLineW: " + patchError;
        }
        else if (!PatchJump(
                     target.process, targetA, reinterpret_cast<void*>(stubPage + 0x10), &patchError))
        {
            RestoreOriginalBytes(target.process, targetW, headW);
            report->error = L"GetCommandLineA: " + patchError;
            ok = false;
        }
    }

    if (suspended && resumeFn != nullptr)
    {
        resumeFn(target.process);
    }

    if (!ok)
    {
        if (state->argvPatched)
        {
            WriteRemoteQword(
                target.process, state->wcmdlnVar, state->originalWcmdln, L"restore _wcmdln");
            WriteRemoteQword(
                target.process, state->acmdlnVar, state->originalAcmdln, L"restore _acmdln");
        }

        return false;
    }

    report->cacheMode = cacheReady;
    report->argvPatched = state->argvPatched;
    report->patched = true;
    return true;
}

bool RemovePatches(const TargetProcess& target, const PatchState& state, RestoreReport* report)
{
    report->pid = target.pid;
    report->error.clear();

    if (!EnsureSameBitness(target.process))
    {
        report->error = LastErrorText();
        return false;
    }

    NtProcessControlFn suspendFn = ResolveNtProcessControl("NtSuspendProcess");
    NtProcessControlFn resumeFn = ResolveNtProcessControl("NtResumeProcess");
    const bool suspended = (suspendFn != nullptr) && (suspendFn(target.process) == 0);

    bool cmdlineRestored = true;
    if (state.cacheMode)
    {
        cmdlineRestored = WriteRemoteQword(
                              target.process, state.cacheSlotW, state.originalCacheW, L"cache GetCommandLineW") &&
                          WriteRemoteQword(
                              target.process, state.cacheSlotA, state.originalCacheA, L"cache GetCommandLineA");
    }
    else
    {
        cmdlineRestored = RestoreOriginalBytes(
                              target.process, reinterpret_cast<void*>(state.targetW), state.originalBytesW) &&
                          RestoreOriginalBytes(
                              target.process, reinterpret_cast<void*>(state.targetA), state.originalBytesA);
    }

    bool argvRestored = true;
    if (state.argvPatched)
    {
        argvRestored = WriteRemoteQword(
                           target.process, state.wcmdlnVar, state.originalWcmdln, L"_wcmdln") &&
                       WriteRemoteQword(
                           target.process, state.acmdlnVar, state.originalAcmdln, L"_acmdln");
    }

    if (suspended && resumeFn != nullptr)
    {
        resumeFn(target.process);
    }

    if (!cmdlineRestored || !argvRestored)
    {
        report->error = L"restore failed: " + LastErrorText();
        return false;
    }

    report->cmdlineRestored = true;
    report->argvRestored = state.argvPatched;
    report->restored = true;
    return true;
}

} // namespace argspoof
