#pragma once

#include <windows.h>

#include <cstddef>
#include <string>

namespace argspoof {

// Allocate `size` bytes in the target and copy `data` into it.
// Returns the remote address or nullptr.
void* WriteRemoteBuffer(HANDLE process, const void* data, size_t size, DWORD protect);

// Allocate read/write memory, copy `data`, then flip the page to PAGE_EXECUTE_READ.
// Executable code never exists as RWX inside the target.
void* WriteRemoteCode(HANDLE process, const void* data, size_t size);

// Change the protection of a remote page (used after writing stubs).
bool MakeRemoteExecutable(HANDLE process, void* address, size_t size);

// Copy a UTF-16 string (with terminator) into the target.
void* WriteRemoteWideString(HANDLE process, const std::wstring& text);

// Copy an ANSI (CP_ACP) version of the string (with terminator) into the target.
void* WriteRemoteAnsiString(HANDLE process, const std::wstring& text);

// Read/write one pointer-sized value in the target (write verifies the readback).
bool ReadRemoteQword(HANDLE process, uintptr_t address, uintptr_t* value);
bool WriteRemoteQword(HANDLE process, uintptr_t address, uintptr_t value, const wchar_t* what);

// Allocate read/write memory within +/-2GB of `nearAddress` so a jmp rel32 can reach
// it; the caller writes code and then calls MakeRemoteExecutable.
void* AllocNear(HANDLE process, void* nearAddress, size_t size);

// Read a NUL-terminated string from the target, up to maxChars.
bool ReadRemoteWideText(HANDLE process, uintptr_t address, std::wstring* out, size_t maxChars);
bool ReadRemoteAnsiText(HANDLE process, uintptr_t address, std::string* out, size_t maxChars);

// Convert UTF-16 to the current ANSI code page (no best-fit surprises for ASCII).
std::string WideToAnsi(const std::wstring& text);

} // namespace argspoof
