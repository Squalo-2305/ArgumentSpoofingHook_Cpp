#include "remote_memory.h"

#include "win_error.h"

#include <cstdint>

namespace argspoof {

void* WriteRemoteBuffer(HANDLE process, const void* data, size_t size, DWORD protect)
{
    void* remote = VirtualAllocEx(process, nullptr, size, MEM_COMMIT | MEM_RESERVE, protect);
    if (remote == nullptr)
    {
        return nullptr;
    }

    if (!WriteProcessMemory(process, remote, data, size, nullptr))
    {
        VirtualFreeEx(process, remote, 0, MEM_RELEASE);
        return nullptr;
    }

    return remote;
}

bool MakeRemoteExecutable(HANDLE process, void* address, size_t size)
{
    DWORD oldProtect = 0;
    if (!VirtualProtectEx(process, address, size, PAGE_EXECUTE_READ, &oldProtect))
    {
        return FailWin32(L"VirtualProtectEx(PAGE_EXECUTE_READ)");
    }

    return true;
}

void* WriteRemoteCode(HANDLE process, const void* data, size_t size)
{
    void* remote = VirtualAllocEx(process, nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote == nullptr)
    {
        return nullptr;
    }

    if (!WriteProcessMemory(process, remote, data, size, nullptr) ||
        !MakeRemoteExecutable(process, remote, size))
    {
        VirtualFreeEx(process, remote, 0, MEM_RELEASE);
        return nullptr;
    }

    return remote;
}

void* WriteRemoteWideString(HANDLE process, const std::wstring& text)
{
    return WriteRemoteBuffer(process, text.c_str(), (text.size() + 1) * sizeof(wchar_t), PAGE_READWRITE);
}

void* WriteRemoteAnsiString(HANDLE process, const std::wstring& text)
{
    const int needed = WideCharToMultiByte(CP_ACP, 0, text.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 0)
    {
        return nullptr;
    }

    std::string ansi(static_cast<size_t>(needed) - 1, '\0');
    if (WideCharToMultiByte(CP_ACP, 0, text.c_str(), -1, &ansi[0], needed, nullptr, nullptr) <= 0)
    {
        return nullptr;
    }

    return WriteRemoteBuffer(process, ansi.c_str(), static_cast<size_t>(needed), PAGE_READWRITE);
}

bool ReadRemoteQword(HANDLE process, uintptr_t address, uintptr_t* value)
{
    SIZE_T read = 0;
    return ReadProcessMemory(process, reinterpret_cast<void*>(address), value, sizeof(*value), &read) &&
           read == sizeof(*value);
}

bool WriteRemoteQword(HANDLE process, uintptr_t address, uintptr_t value, const wchar_t* what)
{
    void* target = reinterpret_cast<void*>(address);
    DWORD oldProtect = 0;
    if (!VirtualProtectEx(process, target, sizeof(value), PAGE_READWRITE, &oldProtect))
    {
        return FailWin32(std::wstring(L"VirtualProtectEx(") + what + L")");
    }

    const BOOL written = WriteProcessMemory(process, target, &value, sizeof(value), nullptr);
    DWORD ignored = 0;
    VirtualProtectEx(process, target, sizeof(value), oldProtect, &ignored);

    if (!written)
    {
        return FailWin32(std::wstring(L"WriteProcessMemory(") + what + L")");
    }

    uintptr_t verify = 0;
    return ReadRemoteQword(process, address, &verify) && verify == value;
}

void* AllocNear(HANDLE process, void* nearAddress, size_t size)
{
    constexpr uintptr_t kStep = 0x10000;
    constexpr uintptr_t kMaxDistance = 0x70000000;
    constexpr uintptr_t kMinAddress = 0x10000;
    constexpr uintptr_t kMaxAddress = 0x7FFFFFFEFFFFull;

    const uintptr_t base = reinterpret_cast<uintptr_t>(nearAddress);

    for (uintptr_t distance = 0; distance < kMaxDistance; distance += kStep)
    {
        for (int sign = -1; sign <= 1; sign += 2)
        {
            uintptr_t candidate = base + (sign * static_cast<int64_t>(distance));
            candidate &= ~(kStep - 1);
            if (candidate < kMinAddress || candidate > kMaxAddress)
            {
                continue;
            }

            void* allocated = VirtualAllocEx(
                process,
                reinterpret_cast<void*>(candidate),
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE);
            if (allocated == nullptr)
            {
                continue;
            }

            const int64_t delta =
                static_cast<int64_t>(reinterpret_cast<uintptr_t>(allocated)) - static_cast<int64_t>(base);
            if (delta > -0x7FF00000 && delta < 0x7FF00000)
            {
                return allocated;
            }

            VirtualFreeEx(process, allocated, 0, MEM_RELEASE);
        }
    }

    return nullptr;
}

bool ReadRemoteWideText(HANDLE process, uintptr_t address, std::wstring* out, size_t maxChars)
{
    std::wstring text;
    const uint8_t* cursor = reinterpret_cast<const uint8_t*>(address);

    while (text.size() < maxChars)
    {
        wchar_t chunk[128];
        SIZE_T read = 0;
        if (!ReadProcessMemory(process, cursor, chunk, sizeof(chunk), &read) || read < sizeof(wchar_t))
        {
            return false;
        }

        const size_t count = read / sizeof(wchar_t);
        for (size_t i = 0; i < count; ++i)
        {
            if (chunk[i] == L'\0')
            {
                *out = text;
                return true;
            }

            text.push_back(chunk[i]);
        }

        cursor += count * sizeof(wchar_t);
    }

    *out = text;
    return true;
}

bool ReadRemoteAnsiText(HANDLE process, uintptr_t address, std::string* out, size_t maxChars)
{
    std::string text;
    const uint8_t* cursor = reinterpret_cast<const uint8_t*>(address);

    while (text.size() < maxChars)
    {
        char chunk[128];
        SIZE_T read = 0;
        if (!ReadProcessMemory(process, cursor, chunk, sizeof(chunk), &read) || read == 0)
        {
            return false;
        }

        for (SIZE_T i = 0; i < read; ++i)
        {
            if (chunk[i] == '\0')
            {
                *out = text;
                return true;
            }

            text.push_back(chunk[i]);
        }

        cursor += read;
    }

    *out = text;
    return true;
}

std::string WideToAnsi(const std::wstring& text)
{
    const int needed = WideCharToMultiByte(CP_ACP, 0, text.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1)
    {
        return std::string();
    }

    std::string ansi(static_cast<size_t>(needed) - 1, '\0');
    WideCharToMultiByte(CP_ACP, 0, text.c_str(), -1, &ansi[0], needed, nullptr, nullptr);
    return ansi;
}

} // namespace argspoof
