#include "code_patch.h"

#include "win_error.h"

#include <cstring>

namespace argspoof {

std::vector<uint8_t> BuildReturnPointerStub(void* value)
{
    std::vector<uint8_t> stub(11, 0x90);
    stub[0] = 0x48;
    stub[1] = 0xB8;
    std::memcpy(stub.data() + 2, &value, sizeof(value));
    stub[10] = 0xC3;
    return stub;
}

bool RestoreOriginalBytes(HANDLE process, void* target, const uint8_t (&original)[5])
{
    DWORD oldProtect = 0;
    if (!VirtualProtectEx(process, target, sizeof(original), PAGE_EXECUTE_READWRITE, &oldProtect))
    {
        return false;
    }

    const BOOL written = WriteProcessMemory(process, target, original, sizeof(original), nullptr);
    FlushInstructionCache(process, target, sizeof(original));

    DWORD ignored = 0;
    VirtualProtectEx(process, target, sizeof(original), oldProtect, &ignored);

    if (!written)
    {
        return false;
    }

    uint8_t verify[5]{};
    SIZE_T read = 0;
    return ReadProcessMemory(process, target, verify, sizeof(verify), &read) &&
           read == sizeof(verify) && std::memcmp(verify, original, sizeof(verify)) == 0;
}

bool PatchJump(HANDLE process, void* target, void* stub, std::wstring* error)
{
    const int64_t relative =
        static_cast<int64_t>(reinterpret_cast<uintptr_t>(stub)) -
        static_cast<int64_t>(reinterpret_cast<uintptr_t>(target) + 5);

    if (relative < INT32_MIN || relative > INT32_MAX)
    {
        *error = L"stub is out of jmp rel32 range";
        return false;
    }

    uint8_t original[5]{};
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, target, original, sizeof(original), &read) || read != sizeof(original))
    {
        *error = L"ReadProcessMemory(target): " + Win32ErrorText(GetLastError());
        return false;
    }

    if (original[0] == 0xE9)
    {
        *error = L"function is already hooked (first byte is E9)";
        return false;
    }

    uint8_t patch[5]{ 0xE9 };
    const int32_t rel32 = static_cast<int32_t>(relative);
    std::memcpy(patch + 1, &rel32, sizeof(rel32));

    DWORD oldProtect = 0;
    if (!VirtualProtectEx(process, target, sizeof(patch), PAGE_EXECUTE_READWRITE, &oldProtect))
    {
        *error = L"VirtualProtectEx(target): " + Win32ErrorText(GetLastError());
        return false;
    }

    const BOOL written = WriteProcessMemory(process, target, patch, sizeof(patch), nullptr);
    const DWORD writeError = written ? ERROR_SUCCESS : GetLastError();

    FlushInstructionCache(process, target, sizeof(patch));

    DWORD ignored = 0;
    VirtualProtectEx(process, target, sizeof(patch), oldProtect, &ignored);

    if (!written)
    {
        *error = L"WriteProcessMemory(target): " + Win32ErrorText(writeError);
        return false;
    }

    uint8_t verify[5]{};
    if (!ReadProcessMemory(process, target, verify, sizeof(verify), &read) ||
        std::memcmp(verify, patch, sizeof(patch)) != 0)
    {
        *error = L"patch verification mismatch";
        return false;
    }

    return true;
}

bool ResolvePointerCacheSlot(HANDLE process, void* getter, uintptr_t* slot, std::wstring* error)
{
    uint8_t code[8]{};
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, getter, code, sizeof(code), &read) || read != sizeof(code))
    {
        *error = L"ReadProcessMemory(getter): " + Win32ErrorText(GetLastError());
        return false;
    }

    if (code[0] != 0x48 || code[1] != 0x8B || code[2] != 0x05 || code[7] != 0xC3)
    {
        *error = L"getter does not match the mov rax,[rip+X]; ret pattern";
        return false;
    }

    int32_t rel32 = 0;
    std::memcpy(&rel32, code + 3, sizeof(rel32));
    *slot = reinterpret_cast<uintptr_t>(getter) + 7 + rel32;
    return true;
}

bool ResolveReturnedVariable(HANDLE process, void* accessor, uintptr_t* variable, std::wstring* error)
{
    uint8_t code[11]{};
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, accessor, code, sizeof(code), &read) || read < 8)
    {
        *error = L"ReadProcessMemory(accessor): " + Win32ErrorText(GetLastError());
        return false;
    }

    if (code[0] == 0x48 && code[1] == 0x8D && code[2] == 0x05 && code[7] == 0xC3)
    {
        int32_t rel32 = 0;
        std::memcpy(&rel32, code + 3, sizeof(rel32));
        *variable = reinterpret_cast<uintptr_t>(accessor) + 7 + rel32;
        return true;
    }

    if (read >= sizeof(code) && code[0] == 0x48 && code[1] == 0xB8 && code[10] == 0xC3)
    {
        uint64_t absolute = 0;
        std::memcpy(&absolute, code + 2, sizeof(absolute));
        *variable = static_cast<uintptr_t>(absolute);
        return true;
    }

    *error = L"accessor does not match the lea rax,[rip+X]; ret pattern";
    return false;
}

} // namespace argspoof
