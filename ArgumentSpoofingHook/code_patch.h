#pragma once

#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

namespace argspoof {

// x64 stub: mov rax, imm64 ; ret  (11 bytes) - returns `value` to the caller.
std::vector<uint8_t> BuildReturnPointerStub(void* value);

// Write back the five original bytes of a patched export and verify.
bool RestoreOriginalBytes(HANDLE process, void* target, const uint8_t (&original)[5]);

// Patch the first five bytes of `target` with "jmp rel32" to `stub` (must be in range).
bool PatchJump(HANDLE process, void* target, void* stub, std::wstring* error);

// Decode a pointer getter of the form 48 8B 05 <rel32> ; C3
// (mov rax, [rip + X]; ret) and return the address of the cached pointer (X).
bool ResolvePointerCacheSlot(HANDLE process, void* getter, uintptr_t* slot, std::wstring* error);

// Decode an accessor that returns the address of a global:
//   48 8D 05 <rel32> ; C3  (lea rax, [rip + X]; ret) or 48 B8 <imm64> ; C3.
bool ResolveReturnedVariable(HANDLE process, void* accessor, uintptr_t* variable, std::wstring* error);

} // namespace argspoof
