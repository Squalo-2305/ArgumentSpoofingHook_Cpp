from pathlib import Path

from argspoof.config import DetectorConfig
from argspoof.layers.l3_behavior import BehaviorProfile, Layer3, load_profiles
from argspoof.models import BehaviorEvent, BehaviorKind as K
from argspoof.registry import ProcessRegistry
from helpers import FakeClock, at, make_record

CFG = DetectorConfig.default()
NOTEPAD = BehaviorProfile("notepad.exe", None, frozenset({K.FILE_WRITE}))


def build(profiles, **rec):
    reg = ProcessRegistry(3600, FakeClock())
    reg.on_start(make_record(**rec))
    return Layer3(reg, CFG, profiles)


def net(ms=1000, pid=100):
    return BehaviorEvent(pid, K.NETWORK_CONNECT, "1.2.3.4:443", at(ms))


def test_disallowed_network_is_flagged_once():
    l3 = build([NOTEPAD])
    assert [s.id for s in l3.on_behavior(net())] == ["L3_NET_UNEXPECTED"]
    assert l3.on_behavior(net(2000)) == []


def test_allowed_or_untracked_kinds_emit_nothing():
    l3 = build([NOTEPAD])
    assert l3.on_behavior(BehaviorEvent(100, K.FILE_WRITE, "x", at(10))) == []


def test_child_spawn_signal():
    l3 = build([NOTEPAD])
    s = l3.on_behavior(BehaviorEvent(100, K.CHILD_PROCESS, "cmd.exe", at(10)))
    assert [x.id for x in s] == ["L3_CHILD_SPAWN_UNEXPECTED"]


def test_event_outside_window_is_ignored():
    assert build([NOTEPAD]).on_behavior(net(61_000)) == []


def test_no_matching_profile_no_signal():
    assert build([NOTEPAD], image="calc.exe", cmd="calc.exe").on_behavior(net()) == []


def test_unknown_pid_no_signal():
    assert build([NOTEPAD]).on_behavior(net(pid=999)) == []


def test_args_regex_is_matched_against_creation_command_line():
    prof = BehaviorProfile("powershell.exe", r"-File\s", frozenset({K.NETWORK_CONNECT}))
    allowed = build([prof], image="powershell.exe", cmd="powershell.exe -File x.ps1")
    other = build([prof], image="powershell.exe", cmd="powershell.exe -enc AAAA")
    assert allowed.on_behavior(net()) == [] and other.on_behavior(net()) == []  # no profile matches the 2nd


def test_shipped_profiles_flag_svchost_without_k_only():
    profiles = load_profiles(str(Path(__file__).resolve().parent.parent / "argspoof" / "profiles.json"))
    bad = build(profiles, image="svchost.exe", cmd=r"C:\Windows\system32\svchost.exe")
    good = build(profiles, image="svchost.exe", cmd=r"C:\Windows\system32\svchost.exe -k netsvcs -p")
    assert [s.id for s in bad.on_behavior(net())] == ["L3_NET_UNEXPECTED"]
    assert good.on_behavior(net()) == []
