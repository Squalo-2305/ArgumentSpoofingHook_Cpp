#pragma once

#include <windows.h>

#include <string>

#include "process_target.h"

namespace argspoof {

struct MessageBoxReport
{
    bool shown = false;
    DWORD pid = 0;
    std::wstring caption;
    std::wstring error;
};

// Run remote code inside the target: GetCommandLineW/A -> MessageBoxW/A, then wait
// until the user closes the box or `timeoutMs` elapses.
bool ShowCommandLineMessageBox(const TargetProcess& target, DWORD timeoutMs, MessageBoxReport* report);

} // namespace argspoof
