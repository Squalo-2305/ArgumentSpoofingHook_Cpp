"""EtwSensor routing, using real captured payloads and a recording sink (no ETW session is started)."""
import copy
import json
from dataclasses import replace
from pathlib import Path

from argspoof.config import DetectorConfig
from argspoof.sensors import parse
from argspoof.sensors.etw_sensor import EtwSensor

FIX = Path(__file__).resolve().parent / "fixtures"


def fx(name):
    return json.loads((FIX / f"{name}.json").read_text(encoding="utf-8"))


class Rec:
    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        return lambda *a: self.calls.append((name, a))


def sensor():
    s = EtwSensor(Rec(), DetectorConfig.default())
    s._devmap = {"\\".join(fx("kernel_process_start")["ImageName"].split("\\")[:3]).lower(): "C:"}
    return s


def names(s):
    return [c[0] for c in s._sink.calls]


def test_kernel_logger_start_routes_to_process_started():
    s = sensor()
    s._dispatch("kl", fx("kernel_logger_opcode1"))
    assert names(s) == ["on_process_started"] and s._sink.calls[0][1][0].baseline_source == "creation"


def test_kernel_logger_end_routes_to_stopped_with_hex_pid():
    s = sensor()
    p = fx("kernel_logger_opcode2")
    s._dispatch("kl", p)
    assert s._sink.calls[0][0] == "on_process_stopped" and s._sink.calls[0][1][0] == parse.parse_int(p["ProcessId"])


def test_dcstart_routes_as_rundown_record():
    s = sensor()
    p = copy.deepcopy(fx("kernel_logger_opcode1"))
    p["EventHeader"]["EventDescriptor"]["Opcode"] = parse.OPCODE_DCSTART
    s._dispatch("kl", p)
    assert s._sink.calls[0][1][0].baseline_source == "rundown"


def test_dcend_and_other_opcodes_are_ignored():
    s = sensor()
    p = copy.deepcopy(fx("kernel_logger_opcode1"))
    p["EventHeader"]["EventDescriptor"]["Opcode"] = parse.OPCODE_DCEND
    s._dispatch("kl", p)
    assert s._sink.calls == []


def test_kernel_process_events_route_to_image_and_load():
    s = sensor()
    s._dispatch("kp", fx("kernel_process_start"))
    s._dispatch("kp", fx("kernel_process_imageload_kernel32_dll"))
    s._dispatch("kp", fx("kernel_process_stop"))        # stop comes from the kernel logger only: ignored here
    assert names(s) == ["on_process_image", "on_image_loaded"]


def test_network_and_audit_routing():
    s = sensor()
    s._dispatch("kn", fx("network_external"))
    s._dispatch("kn", fx("network_loopback"))            # loopback: no behaviour event
    s._dispatch("au", fx("audit_openprocess"))
    assert names(s) == ["on_behavior", "on_open_process"]


def test_sysmon_routing():
    s = sensor()
    s._dispatch("sy", fx("sysmon_eid1_ping"))
    s._dispatch("sy", fx("sysmon_eid25_tampering_SYNTHETIC"))
    s._dispatch("sy", fx("sysmon_eid5_ping"))                 # terminate: not subscribed, ignored
    s._dispatch("sy", fx("sysmon_eid10_creation_handle"))     # ProcessAccess is off in the XML: audit provider covers it
    assert names(s) == ["on_sysmon_create", "on_sysmon_tamper"]


def test_sysmon_ids_requested_from_etw_are_only_the_ones_used():
    from argspoof.sensors.etw_sensor import SYSMON_EVENT_IDS
    assert SYSMON_EVENT_IDS == [1, 25]


def test_queue_overflow_drops_oldest_and_counts():
    s = EtwSensor(Rec(), replace(DetectorConfig.default(), queue_size=2))
    cb = s._callback("kl")
    for i in range(3):
        cb((0, {"n": i}))
    assert s.dropped == 1 and [s._q.get_nowait()[1]["n"] for _ in range(2)] == [1, 2]
