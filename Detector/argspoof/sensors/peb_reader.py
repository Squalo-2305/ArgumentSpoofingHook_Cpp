"""Read-only live command line of another process (Layer 1 checkpoint reader).

Only PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ are requested; nothing is ever written to a target.
Text comes from NtQueryInformationProcess(ProcessCommandLineInformation=60). The raw UNICODE_STRING fields
(Length, MaximumLength, Buffer) are read from RTL_USER_PROCESS_PARAMETERS to expose truncation/relocation:
x64 layout (winternl.h): PEB.ProcessParameters @ +0x20; RTL_USER_PROCESS_PARAMETERS.MaximumLength @ +0,
CommandLine @ +0x70 {USHORT Length, USHORT MaximumLength, PVOID Buffer @ +8}.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes as w

from argspoof.layers.l1_checkpoint import LiveCommandLine

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
PROCESS_BASIC_INFORMATION_CLASS = 0
PROCESS_COMMAND_LINE_INFORMATION_CLASS = 60
PEB_PROCESS_PARAMETERS_OFFSET = 0x20
PARAMS_CMDLINE_OFFSET = 0x70
PARAMS_HEAD_SIZE = 0x80

_ntdll = ctypes.WinDLL("ntdll")
_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.OpenProcess.restype = w.HANDLE
_k32.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
_k32.CloseHandle.argtypes = [w.HANDLE]
_k32.ReadProcessMemory.argtypes = [w.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
_k32.ReadProcessMemory.restype = w.BOOL
_k32.IsWow64Process.argtypes = [w.HANDLE, ctypes.POINTER(w.BOOL)]
_ntdll.NtQueryInformationProcess.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.ULONG, ctypes.POINTER(w.ULONG)]
_ntdll.NtQueryInformationProcess.restype = ctypes.c_long


class _UnicodeString(ctypes.Structure):
    _fields_ = [("Length", ctypes.c_ushort), ("MaximumLength", ctypes.c_ushort), ("Buffer", ctypes.c_void_p)]


class _ProcessBasicInformation(ctypes.Structure):
    _fields_ = [("ExitStatus", ctypes.c_void_p), ("PebBaseAddress", ctypes.c_void_p), ("AffinityMask", ctypes.c_void_p),
                ("BasePriority", ctypes.c_void_p), ("UniqueProcessId", ctypes.c_void_p),
                ("InheritedFromUniqueProcessId", ctypes.c_void_p)]


def _read(h, addr: int, size: int) -> bytes | None:
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    if not _k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got)) or got.value != size:
        return None
    return buf.raw


def _text(h) -> tuple[str | None, str | None]:
    need = w.ULONG(0)
    _ntdll.NtQueryInformationProcess(h, PROCESS_COMMAND_LINE_INFORMATION_CLASS, None, 0, ctypes.byref(need))
    if need.value == 0:
        return None, "ntstatus-no-length"
    buf = ctypes.create_string_buffer(need.value)
    st = _ntdll.NtQueryInformationProcess(h, PROCESS_COMMAND_LINE_INFORMATION_CLASS, buf, need.value, ctypes.byref(need))
    if st != 0:
        return None, f"ntstatus-0x{st & 0xFFFFFFFF:08x}"
    us = _UnicodeString.from_buffer(buf)
    return (ctypes.wstring_at(us.Buffer, us.Length // 2) if us.Buffer and us.Length else ""), None


def _raw_fields(h) -> tuple[int | None, int | None, bool | None]:
    pbi = _ProcessBasicInformation()
    ret = w.ULONG(0)
    if _ntdll.NtQueryInformationProcess(h, PROCESS_BASIC_INFORMATION_CLASS, ctypes.byref(pbi), ctypes.sizeof(pbi),
                                        ctypes.byref(ret)) != 0 or not pbi.PebBaseAddress:
        return None, None, None
    raw = _read(h, pbi.PebBaseAddress + PEB_PROCESS_PARAMETERS_OFFSET, 8)
    if raw is None:
        return None, None, None
    params = int.from_bytes(raw, "little")
    head = _read(h, params, PARAMS_HEAD_SIZE) if params else None
    if head is None:
        return None, None, None
    block_size = int.from_bytes(head[0:4], "little")  # RTL_USER_PROCESS_PARAMETERS.MaximumLength (allocation size)
    us = _UnicodeString.from_buffer_copy(head, PARAMS_CMDLINE_OFFSET)
    inside = bool(us.Buffer) and params <= us.Buffer < params + block_size
    return us.Length, us.MaximumLength, inside


def read_live_command_line(pid: int) -> LiveCommandLine:
    """Never raises; failures are reported in `.error`."""
    try:
        h = _k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
        if not h:
            return LiveCommandLine(None, error=f"open-failed-{ctypes.get_last_error()}")
        try:
            text, err = _text(h)
            if err is not None:
                return LiveCommandLine(None, error=err)
            wow = w.BOOL(0)
            _k32.IsWow64Process(h, ctypes.byref(wow))
            if wow.value:  # 32-bit target: its 64-bit PEB layout differs; keep the text, skip raw-field checks
                return LiveCommandLine(text)
            length, maximum, inside = _raw_fields(h)
            return LiveCommandLine(text, length, maximum, inside)
        finally:
            _k32.CloseHandle(h)
    except Exception as exc:  # defensive: a reader failure must never take the detector down
        return LiveCommandLine(None, error=f"exception-{type(exc).__name__}")
