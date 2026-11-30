#include "module_utils.h"

#include "remote_memory.h"
#include "win_error.h"

#include <cstdint>

#include <tlhelp32.h>

namespace argspoof {

bool FindModuleBase(DWORD pid, const wchar_t* moduleName, void** base)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);

    bool found = false;
    if (Module32FirstW(snapshot, &entry))
    {
        do
        {
            if (_wcsicmp(entry.szModule, moduleName) == 0)
            {
                *base = entry.modBaseAddr;
                found = true;
                break;
            }
        } while (Module32NextW(snapshot, &entry));
    }

    CloseHandle(snapshot);
    return found;
}

bool WaitForModule(DWORD pid, const wchar_t* moduleName, DWORD timeoutMs, void** base)
{
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    for (;;)
    {
        if (FindModuleBase(pid, moduleName, base))
        {
            return true;
        }

        if (GetTickCount64() >= deadline)
        {
            return false;
        }

        Sleep(10);
    }
}

bool ResolveRemoteExport(
    DWORD pid,
    const wchar_t* moduleName,
    const char* exportName,
    void** remoteAddress,
    std::wstring* resolvedModulePath)
{
    HMODULE localModule = GetModuleHandleW(moduleName);
    if (localModule == nullptr)
    {
        // The console tool does not import user32; load it locally only for the RVA.
        localModule = LoadLibraryW(moduleName);
    }

    if (localModule == nullptr)
    {
        return FailWin32(std::wstring(L"load ") + moduleName);
    }

    FARPROC localExport = GetProcAddress(localModule, exportName);
    if (localExport == nullptr)
    {
        return FailWin32(std::wstring(L"GetProcAddress(") + moduleName + L"!" + Widen(exportName) + L")");
    }

    HMODULE owner = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(localExport),
            &owner) ||
        owner == nullptr)
    {
        return FailWin32(L"GetModuleHandleExW(FROM_ADDRESS)");
    }

    wchar_t modulePath[MAX_PATH]{};
    if (GetModuleFileNameW(owner, modulePath, MAX_PATH) == 0)
    {
        return FailWin32(L"GetModuleFileNameW");
    }

    const wchar_t* fileName = wcsrchr(modulePath, L'\\');
    fileName = (fileName != nullptr) ? fileName + 1 : modulePath;

    const uintptr_t rva =
        reinterpret_cast<uintptr_t>(localExport) - reinterpret_cast<uintptr_t>(owner);

    void* remoteBase = nullptr;
    if (!WaitForModule(pid, fileName, 3000, &remoteBase))
    {
        return Fail(std::wstring(L"module ") + fileName + L" is not loaded in the target");
    }

    *remoteAddress = static_cast<uint8_t*>(remoteBase) + rva;
    if (resolvedModulePath != nullptr)
    {
        *resolvedModulePath = modulePath;
    }

    return true;
}

bool IsExecutableAddress(HANDLE process, void* address)
{
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQueryEx(process, address, &info, sizeof(info)) != sizeof(info))
    {
        return false;
    }

    const DWORD protection = info.Protect & 0xFF;
    return protection == PAGE_EXECUTE || protection == PAGE_EXECUTE_READ ||
           protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
}

bool EnsureModuleLoaded(const TargetProcess& target, const wchar_t* moduleName, DWORD timeoutMs)
{
    void* moduleBase = nullptr;
    if (FindModuleBase(target.pid, moduleName, &moduleBase))
    {
        return true;
    }

    void* remoteName = WriteRemoteWideString(target.process, moduleName);
    if (remoteName == nullptr)
    {
        return FailWin32(L"VirtualAllocEx(module name)");
    }

    void* loadLibrary = nullptr;
    std::wstring modulePath;
    if (!ResolveRemoteExport(target.pid, L"kernel32.dll", "LoadLibraryW", &loadLibrary, &modulePath))
    {
        return false;
    }

    HANDLE thread = CreateRemoteThread(
        target.process,
        nullptr,
        0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(loadLibrary),
        remoteName,
        0,
        nullptr);

    if (thread == nullptr)
    {
        return FailWin32(L"CreateRemoteThread(LoadLibraryW)");
    }

    const DWORD wait = WaitForSingleObject(thread, timeoutMs);
    CloseHandle(thread);
    VirtualFreeEx(target.process, remoteName, 0, MEM_RELEASE);

    if (wait != WAIT_OBJECT_0)
    {
        return Fail(L"LoadLibraryW did not finish inside the target (timeout)");
    }

    if (!WaitForModule(target.pid, moduleName, 3000, &moduleBase))
    {
        return Fail(std::wstring(L"could not load ") + moduleName + L" into the target");
    }

    return true;
}

} // namespace argspoof
