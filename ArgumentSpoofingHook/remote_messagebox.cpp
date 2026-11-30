#include "remote_messagebox.h"

#include "module_utils.h"
#include "remote_memory.h"
#include "win_error.h"

#include <cstdint>
#include <vector>

namespace argspoof {

namespace {

// Remote x64 code:
//   sub  rsp,8
//   mov  rax, GetCommandLineW ; call rax ; mov rdx, rax        ; text
//   xor  ecx, ecx            ; hwnd = NULL
//   mov  r8, <captionW>      ; title
//   xor  r9d, r9d            ; MB_OK
//   mov  rax, MessageBoxW ; call rax
//   ... repeated with GetCommandLineA / MessageBoxA
//   add  rsp,8 ; ret
// sub/add rsp,8 keeps the x64 ABI alignment (entry rsp == 8 mod 16, so rsp must be
// 0 mod 16 before `call`).
std::vector<uint8_t> BuildMessageBoxCode(
    uintptr_t getCommandLineW,
    uintptr_t getCommandLineA,
    uintptr_t messageBoxW,
    uintptr_t messageBoxA,
    uintptr_t captionW,
    uintptr_t captionA)
{
    std::vector<uint8_t> code;

    const auto emitImm64 = [&code](uintptr_t value)
    {
        for (int i = 0; i < 8; ++i)
        {
            code.push_back(static_cast<uint8_t>((value >> (8 * i)) & 0xFF));
        }
    };

    const auto emitMovRax = [&](uintptr_t value)
    {
        code.push_back(0x48); code.push_back(0xB8); emitImm64(value);          // mov rax, imm64
    };

    const auto emitShow = [&](uintptr_t getCommandLine, uintptr_t caption, uintptr_t messageBox)
    {
        emitMovRax(getCommandLine);
        code.push_back(0xFF); code.push_back(0xD0);                            // call rax
        code.push_back(0x48); code.push_back(0x89); code.push_back(0xC2);      // mov rdx, rax
        code.push_back(0x31); code.push_back(0xC9);                            // xor ecx, ecx
        code.push_back(0x49); code.push_back(0xB8); emitImm64(caption);        // mov r8, imm64
        code.push_back(0x45); code.push_back(0x31); code.push_back(0xC9);      // xor r9d, r9d
        emitMovRax(messageBox);
        code.push_back(0xFF); code.push_back(0xD0);                            // call rax
    };

    code.push_back(0x48); code.push_back(0x83); code.push_back(0xEC); code.push_back(0x08); // sub rsp, 8
    emitShow(getCommandLineW, captionW, messageBoxW);
    emitShow(getCommandLineA, captionA, messageBoxA);
    code.push_back(0x48); code.push_back(0x83); code.push_back(0xC4); code.push_back(0x08); // add rsp, 8
    code.push_back(0xC3);                                                                   // ret

    return code;
}

} // namespace

bool ShowCommandLineMessageBox(const TargetProcess& target, DWORD timeoutMs, MessageBoxReport* report)
{
    report->pid = target.pid;
    report->shown = false;
    report->caption.clear();
    report->error.clear();

    if (!EnsureSameBitness(target.process))
    {
        report->error = LastErrorText();
        return false;
    }

    if (!EnsureModuleLoaded(target, L"user32.dll", timeoutMs))
    {
        report->error = LastErrorText();
        return false;
    }

    void* getCommandLineW = nullptr;
    void* getCommandLineA = nullptr;
    void* messageBoxW = nullptr;
    void* messageBoxA = nullptr;
    std::wstring modulePath;

    if (!ResolveRemoteExport(target.pid, L"kernel32.dll", "GetCommandLineW", &getCommandLineW, &modulePath) ||
        !ResolveRemoteExport(target.pid, L"kernel32.dll", "GetCommandLineA", &getCommandLineA, &modulePath) ||
        !ResolveRemoteExport(target.pid, L"user32.dll", "MessageBoxW", &messageBoxW, &modulePath) ||
        !ResolveRemoteExport(target.pid, L"user32.dll", "MessageBoxA", &messageBoxA, &modulePath))
    {
        report->error = LastErrorText();
        return false;
    }

    const std::wstring suffix = L" (PID " + std::to_wstring(target.pid) + L")";
    report->caption = L"ArgumentSpoofingHook - GetCommandLineW" + suffix;
    const std::wstring captionA = L"ArgumentSpoofingHook - GetCommandLineA" + suffix;

    void* captionWRemote = WriteRemoteWideString(target.process, report->caption);
    void* captionARemote = WriteRemoteAnsiString(target.process, captionA);
    if (captionWRemote == nullptr || captionARemote == nullptr)
    {
        report->error = L"cannot write the MessageBox captions into the target (" +
                        Win32ErrorText(GetLastError()) + L")";
        return false;
    }

    const std::vector<uint8_t> code = BuildMessageBoxCode(
        reinterpret_cast<uintptr_t>(getCommandLineW),
        reinterpret_cast<uintptr_t>(getCommandLineA),
        reinterpret_cast<uintptr_t>(messageBoxW),
        reinterpret_cast<uintptr_t>(messageBoxA),
        reinterpret_cast<uintptr_t>(captionWRemote),
        reinterpret_cast<uintptr_t>(captionARemote));

    uint8_t* remoteCode = static_cast<uint8_t*>(
        WriteRemoteCode(target.process, code.data(), code.size()));
    if (remoteCode == nullptr)
    {
        report->error = L"cannot write the remote MessageBox code (" +
                        Win32ErrorText(GetLastError()) + L")";
        return false;
    }

    HANDLE thread = CreateRemoteThread(
        target.process, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(remoteCode), nullptr, 0, nullptr);
    if (thread == nullptr)
    {
        report->error = L"CreateRemoteThread: " + Win32ErrorText(GetLastError());
        return false;
    }

    // Wait for the user to close the box; on timeout the box is still considered shown
    // because the strings stay allocated in the target.
    WaitForSingleObject(thread, timeoutMs);
    CloseHandle(thread);

    report->shown = true;
    return true;
}

} // namespace argspoof
