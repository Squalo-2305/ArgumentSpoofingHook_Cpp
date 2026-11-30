import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from argspoof.models import BehaviorKind
from argspoof.sensors import parse

FIX = Path(__file__).resolve().parent / "fixtures"


def fx(name):
    return json.loads((FIX / f"{name}.json").read_text(encoding="utf-8"))


def devmap_for(payload):
    dev = "\\".join(payload["ImageName"].split("\\")[:3]).lower()
    return {dev: "C:"}


def test_parse_int_hex_and_decimal():
    assert parse.parse_int("0x8618") == 34328 and parse.parse_int("18276") == 18276


def test_strip_bidi_and_create_time_with_lrm_marks():
    raw = "\u200e2026\u200e-\u200e10\u200e-\u200e31T08:34:44.311867000Z"
    assert parse.strip_bidi(raw) == "2026-10-31T08:34:44.311867000Z"
    assert parse.parse_create_time(raw) == datetime(2026, 10, 31, 8, 34, 44, 311867, tzinfo=timezone.utc)


def test_filetime_roundtrip():
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    dt = datetime(2026, 10, 31, 8, 34, 44, 311892, tzinfo=timezone.utc)
    ft = ((dt - epoch) // timedelta(microseconds=1)) * 10
    assert parse.filetime_to_datetime(ft) == dt


def test_nt_to_dos_path():
    m = {"\\device\\harddiskvolume3": "C:"}
    assert parse.nt_to_dos_path("\\Device\\HarddiskVolume3\\Windows\\System32\\PING.EXE", m) == "C:\\Windows\\System32\\PING.EXE"
    assert parse.nt_to_dos_path("\\Device\\Other\\x.exe", m) == "\\Device\\Other\\x.exe"


@pytest.mark.parametrize("addr,expected", [("127.0.0.1", False), ("::1", False), ("0.0.0.0", False), ("::", False),
                                           ("10.0.0.5", True), ("203.0.113.1", True), ("2001:db8::1", True), ("garbage", False)])
def test_is_external_addr(addr, expected):
    assert parse.is_external_addr(addr) is expected


def test_build_device_map_resolves_system_drive():
    m = parse.build_device_map()
    assert "C:" in m.values() and all(k.startswith("\\device\\") for k in m)


def test_kernel_logger_start_fixture_becomes_creation_record():
    r = parse.to_process_record(fx("kernel_logger_opcode1"))
    assert r.key.pid == 0x6C3C or r.key.pid == parse.parse_int(fx("kernel_logger_opcode1")["ProcessId"])
    assert r.parent_pid == parse.parse_int(fx("kernel_logger_opcode1")["ParentId"])
    assert r.creation_command_line == "ping -n 2 127.0.0.1 -w 300" and r.image_path == "PING.EXE"
    assert r.baseline_source == "creation" and r.created_utc.tzinfo is not None


def test_dcstart_opcode_becomes_rundown_record():
    p = copy.deepcopy(fx("kernel_logger_opcode1"))
    p["EventHeader"]["EventDescriptor"]["Opcode"] = parse.OPCODE_DCSTART
    assert parse.to_process_record(p).baseline_source == "rundown"


def test_end_event_opcode():
    assert parse.opcode(fx("kernel_logger_opcode2")) == parse.OPCODE_END


def test_image_load_fixture_uses_decimal_pid_and_dos_path():
    p = fx("kernel_process_imageload_kernel32_dll")
    e = parse.to_image_load(p, devmap_for(p))
    assert e.pid == int(p["ProcessID"]) and e.image_path.lower().endswith("\\windows\\system32\\kernel32.dll")
    assert e.image_path.startswith("C:\\")


def test_process_start_fixture_gives_full_image_path_and_create_time():
    p = fx("kernel_process_start")
    pid, path, created = parse.to_process_image(p, devmap_for(p))
    assert pid == int(p["ProcessID"]) and path.upper().endswith("PING.EXE") and created.year == 2026


def test_open_process_fixture():
    p = fx("audit_openprocess")
    e = parse.to_open_process(p)
    assert e.source_pid == p["EventHeader"]["ProcessId"] and e.target_pid == int(p["TargetProcessId"])
    assert e.desired_access == 56


def test_non_openprocess_audit_event_ignored():
    p = copy.deepcopy(fx("audit_openprocess"))
    p["EventHeader"]["EventDescriptor"]["Id"] = 6
    assert parse.to_open_process(p) is None


def test_sysmon_time_parsing():
    assert parse.parse_sysmon_time("2026-10-31 10:06:33.560") == datetime(2026, 10, 31, 10, 6, 33, 560000, tzinfo=timezone.utc)


def test_sysmon_eid1_fixture():
    p = fx("sysmon_eid1_ping")
    e = parse.to_sysmon_create(p)
    assert e.pid == int(p["ProcessId"]) and e.command_line == "ping -n 2 127.0.0.1 -w 300"
    assert e.original_file_name == "ping.exe" and e.image.upper().endswith("PING.EXE")
    assert e.parent_pid == int(p["ParentProcessId"]) and e.guid.startswith("{") and e.integrity == "High"
    assert e.hashes.startswith("SHA256=") and e.at_utc.tzinfo is not None


def test_sysmon_eid1_matches_the_kernel_logger_baseline_format():
    # same command line in both independent sources for a benign process (captured in two runs, same argv)
    assert parse.to_process_record(fx("kernel_logger_opcode1")).creation_command_line == parse.to_sysmon_create(fx("sysmon_eid1_ping")).command_line


def test_sysmon_optional_fields_become_none():
    p = copy.deepcopy(fx("sysmon_eid1_ping"))
    p["OriginalFileName"] = "-"
    p["ParentCommandLine"] = ""
    e = parse.to_sysmon_create(p)
    assert e.original_file_name is None and e.parent_command_line is None


def test_sysmon_other_event_ids_are_ignored_by_create_parser():
    assert parse.to_sysmon_create(fx("sysmon_eid5_ping")) is None
    assert parse.to_sysmon_create(fx("sysmon_eid10_creation_handle")) is None


def test_sysmon_eid25_synthetic_fixture():
    e = parse.to_sysmon_tamper(fx("sysmon_eid25_tampering_SYNTHETIC"))
    assert e.pid == 4242 and e.kind == "Image is replaced" and e.image.endswith("svchost.exe")
    assert parse.to_sysmon_tamper(fx("sysmon_eid1_ping")) is None


def test_network_fixtures():
    b = parse.to_network_behavior(fx("network_external"))
    assert b.kind is BehaviorKind.NETWORK_CONNECT and b.target == "203.0.113.1:9"
    assert parse.to_network_behavior(fx("network_loopback")) is None
