#include "win_error.h"

namespace argspoof {

namespace {

std::wstring g_lastError;

} // namespace

const std::wstring& LastErrorText()
{
    return g_lastError;
}

bool Fail(const std::wstring& text)
{
    g_lastError = text;
    return false;
}

std::wstring Win32ErrorText(DWORD code)
{
    wchar_t* buffer = nullptr;
    const DWORD length = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr,
        code,
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<wchar_t*>(&buffer),
        0,
        nullptr);

    std::wstring text;
    if (length != 0 && buffer != nullptr)
    {
        text.assign(buffer, length);
        LocalFree(buffer);
        while (!text.empty() && (text.back() == L'\n' || text.back() == L'\r' || text.back() == L' '))
        {
            text.pop_back();
        }
    }
    else
    {
        text = L"error " + std::to_wstring(code);
    }

    return text;
}

bool FailWin32(const std::wstring& action, DWORD code)
{
    return Fail(action + L" failed (" + Win32ErrorText(code) + L")");
}

std::wstring Widen(const char* text)
{
    std::wstring result;
    for (; text != nullptr && *text != '\0'; ++text)
    {
        result.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*text)));
    }

    return result;
}

} // namespace argspoof
