"""Pure converters from pywintrace payload dicts (as delivered by `event_callback((event_id, dict))`) into
detector events. Only build_device_map() touches Win32. Field quirks handled here (verified on real captures):
- NT Kernel Logger `ProcessId`/`ParentId` are hex strings ("0x6C3C"); Kernel-Process `ProcessID` is decimal.
- Kernel-Process `CreateTime` contains U+200E marks.
- The start/end distinction lives in EventHeader.EventDescriptor.Opcode (event id is always 0): 1 Start, 2 End,
  3 DCStart (rundown), 4 DCEnd.
- Image names are NT device paths (\\Device\\HarddiskVolume3\\...)."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from argspoof.models import (BehaviorEvent, BehaviorKind, ImageLoadEvent, OpenProcessEvent, ProcessKey,
                             ProcessRecord, SysmonCreateEvent, SysmonTamperEvent)

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
OPCODE_START, OPCODE_END, OPCODE_DCSTART, OPCODE_DCEND = 1, 2, 3, 4


def parse_int(s: Any) -> int:
    t = str(s).strip()
    return int(t, 16) if t.lower().startswith("0x") else int(t)


def strip_bidi(s: str) -> str:
    return s.replace("‎", "").replace("‏", "")


def filetime_to_datetime(ft: int) -> datetime:
    return _FILETIME_EPOCH + timedelta(microseconds=ft // 10)


def parse_create_time(s: str) -> datetime:
    t = strip_bidi(s).strip().replace("Z", "+00:00")
    m = re.match(r"^(.*?)\.(\d+)(.*)$", t)  # fromisoformat accepts at most 6 fractional digits
    if m:
        t = f"{m.group(1)}.{m.group(2)[:6]}{m.group(3)}"
    dt = datetime.fromisoformat(t)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def header_time(payload: Mapping[str, Any]) -> datetime:
    return filetime_to_datetime(int(payload["EventHeader"]["TimeStamp"]))


def opcode(payload: Mapping[str, Any]) -> int:
    return int(payload["EventHeader"]["EventDescriptor"]["Opcode"])


def event_descriptor_id(payload: Mapping[str, Any]) -> int:
    return int(payload["EventHeader"]["EventDescriptor"]["Id"])


def build_device_map() -> dict[str, str]:
    """{'\\device\\harddiskvolume3': 'C:'} from QueryDosDeviceW (lower-cased keys)."""
    import ctypes
    k32 = ctypes.WinDLL("kernel32")
    buf = ctypes.create_unicode_buffer(1024)
    out = {}
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        if k32.QueryDosDeviceW(f"{letter}:", buf, 1024):
            out[buf.value.lower()] = f"{letter}:"
    return out


def nt_to_dos_path(nt_path: str, device_map: Mapping[str, str]) -> str:
    low = nt_path.lower()
    for dev, drive in device_map.items():
        if low == dev or low.startswith(dev + "\\"):
            return drive + nt_path[len(dev):]
    return nt_path


def is_external_addr(addr: str) -> bool:
    """True for anything that is not loopback/unspecified. Private LAN ranges count as network activity."""
    try:
        ip = ipaddress.ip_address(str(addr).strip())
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified)


def to_process_record(payload: Mapping[str, Any]) -> ProcessRecord:
    """NT Kernel Logger process event -> ProcessRecord. Start (opcode 1) is a trusted creation baseline;
    DCStart (opcode 3, rundown) describes a process that already existed."""
    op = opcode(payload)
    at = header_time(payload)
    return ProcessRecord(
        key=ProcessKey(parse_int(payload["ProcessId"]), at),
        parent_pid=parse_int(payload["ParentId"]),
        image_path=str(payload.get("ImageFileName", "")),
        creation_command_line=payload.get("CommandLine"),
        created_utc=at,
        baseline_source="creation" if op == OPCODE_START else "rundown",
    )


def to_image_load(payload: Mapping[str, Any], device_map: Mapping[str, str]) -> ImageLoadEvent:
    return ImageLoadEvent(parse_int(payload["ProcessID"]), nt_to_dos_path(payload["ImageName"], device_map),
                          header_time(payload))


def to_process_image(payload: Mapping[str, Any], device_map: Mapping[str, str]) -> tuple[int, str, datetime]:
    """Kernel-Process ProcessStart -> (pid, full DOS image path, create time)."""
    return (parse_int(payload["ProcessID"]), nt_to_dos_path(payload["ImageName"], device_map),
            parse_create_time(payload["CreateTime"]))


def parse_sysmon_time(s: str) -> datetime:
    """Sysmon UtcTime, e.g. '2026-10-31 10:06:33.560' (UTC)."""
    return datetime.strptime(s.strip(), "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)


def _opt(payload: Mapping[str, Any], key: str) -> str | None:
    v = payload.get(key)
    return None if v in (None, "", "-") else str(v)


def to_sysmon_create(payload: Mapping[str, Any]) -> SysmonCreateEvent | None:
    """Sysmon EID 1 (ProcessCreate)."""
    if event_descriptor_id(payload) != 1:
        return None
    return SysmonCreateEvent(
        pid=parse_int(payload["ProcessId"]), guid=str(payload.get("ProcessGuid", "")),
        image=str(payload.get("Image", "")), command_line=str(payload.get("CommandLine", "")),
        parent_pid=parse_int(payload["ParentProcessId"]), parent_command_line=_opt(payload, "ParentCommandLine"),
        original_file_name=_opt(payload, "OriginalFileName"), user=_opt(payload, "User"),
        integrity=_opt(payload, "IntegrityLevel"), hashes=_opt(payload, "Hashes"),
        at_utc=parse_sysmon_time(payload["UtcTime"]))


def to_sysmon_tamper(payload: Mapping[str, Any]) -> SysmonTamperEvent | None:
    """Sysmon EID 25 (ProcessTampering). Field names follow the Sysmon schema; no live sample could be produced
    safely, so this one is covered by a synthetic fixture only."""
    if event_descriptor_id(payload) != 25:
        return None
    return SysmonTamperEvent(pid=parse_int(payload["ProcessId"]), guid=str(payload.get("ProcessGuid", "")),
                             image=str(payload.get("Image", "")), kind=str(payload.get("Type", "")),
                             at_utc=parse_sysmon_time(payload["UtcTime"]))


def to_open_process(payload: Mapping[str, Any]) -> OpenProcessEvent | None:
    """Kernel-Audit-API-Calls id 5 (OpenProcess). Emitter pid comes from the event header."""
    if event_descriptor_id(payload) != 5:
        return None
    return OpenProcessEvent(int(payload["EventHeader"]["ProcessId"]), parse_int(payload["TargetProcessId"]),
                            parse_int(payload["DesiredAccess"]), header_time(payload))


def to_network_behavior(payload: Mapping[str, Any]) -> BehaviorEvent | None:
    daddr = str(payload.get("daddr", ""))
    if "PID" not in payload or not is_external_addr(daddr):
        return None
    return BehaviorEvent(parse_int(payload["PID"]), BehaviorKind.NETWORK_CONNECT,
                         f"{daddr}:{payload.get('dport', '?')}", header_time(payload))
