// Sample target process for the spawn demo.
//
// Prints the arguments it received (main or wmain), prints GetCommandLineW/A and
// re-parses the raw command line, then shows both command lines in MessageBoxes.
// Build with /DUSE_WMAIN to get the wmain variant.

#include <windows.h>
#include <shellapi.h>

#include <cstdio>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")

namespace {

void PrintCommandLine()
{
    std::printf("\nGetCommandLineW() = [%ls]\n", GetCommandLineW());
    std::printf("GetCommandLineA() = [%s]\n", GetCommandLineA());

    int reparsedArgc = 0;
    LPWSTR* reparsed = CommandLineToArgvW(GetCommandLineW(), &reparsedArgc);
    if (reparsed != nullptr)
    {
        std::printf("re-parsed from GetCommandLineW(): argc = %d\n", reparsedArgc);
        for (int i = 0; i < reparsedArgc; ++i)
        {
            std::printf("  raw[%d] = [%ls]\n", i, reparsed[i]);
        }

        LocalFree(reparsed);
    }

    std::fflush(stdout);
}

void ShowCommandLineBoxes()
{
    std::fflush(stdout);

    SetLastError(ERROR_SUCCESS);
    const int resultW = MessageBoxW(
        nullptr,
        GetCommandLineW(),
        L"GetCommandLineW()",
        MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
    std::printf("MessageBoxW returned %d, GetLastError = %lu\n", resultW, GetLastError());

    SetLastError(ERROR_SUCCESS);
    const int resultA = MessageBoxA(
        nullptr,
        GetCommandLineA(),
        "GetCommandLineA()",
        MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
    std::printf("MessageBoxA returned %d, GetLastError = %lu\n", resultA, GetLastError());

    std::fflush(stdout);
}

} // namespace

#ifdef USE_WMAIN

int wmain(int argc, wchar_t** argv)
{
    std::printf("entry point = wmain\nargc = %d\n", argc);
    for (int i = 0; i < argc; ++i)
    {
        std::printf("argv[%d] = [%ls]\n", i, argv[i]);
    }

    PrintCommandLine();
    ShowCommandLineBoxes();
    std::printf("message boxes closed\n");
    return 0;
}

#else

int main(int argc, char** argv)
{
    std::printf("entry point = main\nargc = %d\n", argc);
    for (int i = 0; i < argc; ++i)
    {
        std::printf("argv[%d] = [%s]\n", i, argv[i]);
    }

    PrintCommandLine();
    ShowCommandLineBoxes();
    std::printf("message boxes closed\n");
    return 0;
}

#endif
