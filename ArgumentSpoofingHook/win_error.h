#pragma once

#include <windows.h>

#include <string>

namespace argspoof {

// Last error text produced by a failed call (empty if none).
const std::wstring& LastErrorText();

// Store an error message and return false (helper for "return Fail(...)").
bool Fail(const std::wstring& text);

// Store "<action> failed (<win32 text>)" and return false.
bool FailWin32(const std::wstring& action, DWORD code = GetLastError());

// FormatMessageW wrapper: readable text for a Win32 error code.
std::wstring Win32ErrorText(DWORD code);

// Narrow ASCII export names -> wide, for error messages.
std::wstring Widen(const char* text);

} // namespace argspoof
