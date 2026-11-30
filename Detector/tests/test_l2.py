from argspoof.config import DetectorConfig
from argspoof.layers.l2_suspended import Layer2
from argspoof.models import ImageLoadEvent, OpenProcessEvent
from argspoof.registry import ProcessRegistry
from helpers import FakeClock, at, make_record

CFG = DetectorConfig.default()


def setup(**rec_kwargs):
    reg = ProcessRegistry(3600, FakeClock())
    l2 = Layer2(reg, CFG)
    rec = make_record(**rec_kwargs)
    reg.on_start(rec)
    l2.on_process_started(rec)
    return reg, l2, rec


def load(l2, pid, name, ms=0):
    return l2.on_image_load(ImageLoadEvent(pid, "C:\\Windows\\System32\\" + name, at(ms)))


def test_first_image_after_exe_and_ntdll_is_resume_once():
    _, l2, rec = setup()
    assert load(l2, 100, "notepad.exe") is False
    assert load(l2, 100, "ntdll.dll") is False
    assert load(l2, 100, "kernel32.dll") is True
    assert load(l2, 100, "kernelbase.dll") is False


def test_still_suspended_after_window_emits_once():
    _, l2, rec = setup()
    load(l2, 100, "notepad.exe"), load(l2, 100, "ntdll.dll")
    assert l2.on_tick(at(1000)) == []
    s = l2.on_tick(at(2500))
    assert [x.id for x in s] == ["L2_SUSPENDED_START"] and s[0].weight == 30
    assert l2.on_tick(at(3000)) == []


def test_resumed_process_never_flagged_suspended():
    _, l2, _ = setup()
    load(l2, 100, "notepad.exe"), load(l2, 100, "ntdll.dll"), load(l2, 100, "kernel32.dll")
    assert l2.on_tick(at(10_000)) == []


def test_rundown_process_is_skipped():
    _, l2, _ = setup(src="rundown")
    assert l2.on_tick(at(10_000)) == []


def test_images_before_start_event_are_attached_to_the_process():
    reg = ProcessRegistry(3600, FakeClock())
    l2 = Layer2(reg, CFG)
    load(l2, 100, "notepad.exe"), load(l2, 100, "ntdll.dll")      # image events win the cross-session race
    rec = make_record()
    reg.on_start(rec)
    l2.on_process_started(rec)
    assert [x.id for x in l2.on_tick(at(2500))] == ["L2_SUSPENDED_START"]


def test_orphan_state_is_dropped_after_timeout():
    reg = ProcessRegistry(3600, FakeClock())
    l2 = Layer2(reg, CFG)
    load(l2, 555, "x.exe")
    l2.on_tick(at(11_000))
    assert l2.on_image_load(ImageLoadEvent(555, "C:\\a\\y.exe", at(12_000))) is False  # state restarted: y.exe is "exe"


def test_early_vm_write_open_from_parent_emits():
    _, l2, _ = setup()
    s = l2.on_open_process(OpenProcessEvent(10, 100, 0x38, at(100)))
    assert [x.id for x in s] == ["L2_REMOTE_WRITE_EARLY"] and s[0].weight == 50


def test_open_from_non_parent_is_supporting_evidence():
    _, l2, _ = setup()
    s = l2.on_open_process(OpenProcessEvent(99, 100, 0x38, at(100)))   # detached injector, not the parent
    assert [x.id for x in s] == ["L2_REMOTE_WRITE"] and s[0].weight == 40
    assert "non-parent pid 99" in s[0].detail


def test_open_without_vm_write_is_ignored():
    _, l2, _ = setup()
    assert l2.on_open_process(OpenProcessEvent(10, 100, 0x1000, at(100))) == []
    assert l2.on_open_process(OpenProcessEvent(99, 100, 0x1000, at(100))) == []


def test_open_after_window_is_supporting_evidence_not_early():
    _, l2, _ = setup()
    s = l2.on_open_process(OpenProcessEvent(10, 100, 0x38, at(5000)))
    assert [x.id for x in s] == ["L2_REMOTE_WRITE"]


def test_open_after_resume_is_supporting_evidence():
    _, l2, _ = setup()
    load(l2, 100, "notepad.exe"), load(l2, 100, "ntdll.dll"), load(l2, 100, "kernel32.dll")
    s = l2.on_open_process(OpenProcessEvent(10, 100, 0x38, at(100)))
    assert [x.id for x in s] == ["L2_REMOTE_WRITE"] and "after it started running" in s[0].detail


def test_open_timestamped_before_the_resume_is_still_early():
    """The image-load session can be processed before the audit one; the event clock decides, not the arrival."""
    _, l2, _ = setup()
    load(l2, 100, "notepad.exe"), load(l2, 100, "ntdll.dll"), load(l2, 100, "kernel32.dll", ms=5000)
    s = l2.on_open_process(OpenProcessEvent(10, 100, 0x38, at(100)))    # handle taken 4.9 s before the resume
    assert [x.id for x in s] == ["L2_REMOTE_WRITE_EARLY"]


def test_full_access_mask_from_a_non_parent_is_still_flagged():
    _, l2, _ = setup()
    s = l2.on_open_process(OpenProcessEvent(99, 100, 0x1FFFFF, at(100)))
    assert [x.id for x in s] == ["L2_REMOTE_WRITE"] and "0x1fffff" in s[0].detail


def test_each_remote_write_signal_is_emitted_once_per_process():
    _, l2, _ = setup()
    first = l2.on_open_process(OpenProcessEvent(99, 100, 0x38, at(100)))
    second = l2.on_open_process(OpenProcessEvent(99, 100, 0x38, at(200)))
    assert len(first) == 1 and second == []


def test_a_process_opening_itself_is_ignored():
    _, l2, _ = setup()
    assert l2.on_open_process(OpenProcessEvent(100, 100, 0x38, at(100))) == []


def test_sensitive_target_adds_extra_signal():
    _, l2, _ = setup(image="lsass.exe")
    s = l2.on_open_process(OpenProcessEvent(10, 100, 0x38, at(100)))
    assert [x.id for x in s] == ["L2_REMOTE_WRITE_EARLY", "L2_WRITE_SENSITIVE_TARGET"]


def test_process_stop_clears_state():
    _, l2, _ = setup()
    l2.on_process_stopped(100)
    assert l2.on_tick(at(10_000)) == []


def test_shim_image_before_the_exe_does_not_consume_the_exe_slot():
    _, l2, _ = setup()
    assert load(l2, 100, "apphelp.dll") is False          # shim loads before the exe
    assert [x.id for x in l2.on_tick(at(2500))] == ["L2_SUSPENDED_START"]
    assert load(l2, 100, "NOTEPAD.EXE", ms=3000) is False  # the exe itself, case-insensitive
    assert load(l2, 100, "kernel32.dll", ms=3100) is True
    assert load(l2, 100, "kernelbase.dll", ms=3200) is False


def test_exe_is_recognised_by_path_not_by_load_order():
    _, l2, _ = setup(image=r"C:\Windows\System32\notepad.exe")
    assert load(l2, 100, "notepad.exe") is False and load(l2, 100, "ntdll.dll") is False
    assert load(l2, 100, "kernel32.dll") is True


def test_a_different_image_is_not_mistaken_for_the_exe():
    reg, l2, _ = setup(image=r"C:\Windows\System32\notepad.exe")
    assert load(l2, 100, "other.dll") is False            # not the exe: slot stays open
    assert load(l2, 100, "notepad.exe") is False
    assert load(l2, 100, "kernel32.dll") is True
