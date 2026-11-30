from argspoof.config import DetectorConfig
from argspoof.layers.l1_checkpoint import LiveCommandLine
from argspoof.layers.l3_behavior import BehaviorProfile
from argspoof.models import BehaviorKind as K, ImageLoadEvent
from argspoof.pipeline import DetectionPipeline
from helpers import FakeClock, T0, at, make_record

CFG = DetectorConfig.default()


class Rig:
    def __init__(self, live="notepad.exe", profiles=(), cfg=CFG, sink_async=False):
        self.clock = FakeClock()
        self.alerts, self.signals, self.reads = [], [], []
        self.live = live
        self.pipe = DetectionPipeline(cfg, self.clock, self._read, self.alerts.append, profiles,
                                      self.signals.append, demand_async=False, sink_async=sink_async)

    def _read(self, pid):
        self.reads.append(pid)
        if isinstance(self.live, LiveCommandLine):
            return self.live
        return LiveCommandLine(self.live)

    def start(self, **kw):
        rec = make_record(**kw)
        self.pipe.on_process_started(rec)
        return rec

    def load(self, pid, *names, ms=0):
        for n in names:
            self.pipe.on_image_loaded(ImageLoadEvent(pid, "C:\\Windows\\System32\\" + n, at(ms)))

    def ids(self):
        return [s.id for s in self.signals]


def test_resume_triggers_immediate_checkpoint_and_mismatch_alerts():
    r = Rig(live="notepad.exe -enc AAAA")
    r.start(cmd="notepad.exe -nop")
    r.load(100, "notepad.exe", "ntdll.dll")
    assert r.reads == []
    r.load(100, "kernel32.dll")                       # resume
    assert r.ids() == ["L1_MISMATCH"] and len(r.alerts) == 1
    a = r.alerts[0]
    assert a.score == 70 and a.info["creation_command_line"] == "notepad.exe -nop" and a.key.pid == 100


def test_resume_seen_before_start_event_still_triggers_checkpoint():
    r = Rig(live="notepad.exe -enc AAAA")
    r.load(100, "notepad.exe", "ntdll.dll", "kernel32.dll")       # image session overtakes the kernel logger session
    assert r.reads == [] and r.pipe.stats["resume_deferred"] == 1
    r.start(cmd="notepad.exe -nop")
    assert r.ids() == ["L1_MISMATCH"] and r.pipe.stats["checkpoint_resume"] == 1


def test_resume_event_stamped_slightly_before_start_event_still_checkpoints():
    # real behaviour: the start event carries a timestamp a few ms AFTER the kernel32 image load
    r = Rig(live="notepad.exe -enc AAAA")
    r.start(cmd="notepad.exe -nop", created=at(30))
    r.load(100, "notepad.exe", "ntdll.dll", "kernel32.dll", ms=10)
    assert r.ids() == ["L1_MISMATCH"]


def test_resume_event_from_previous_pid_owner_is_not_applied_to_a_much_newer_record():
    r = Rig(live="x -enc")
    r.start(image="x.exe", cmd="x", created=at(10_000))
    r.load(100, "x.exe", "ntdll.dll", "kernel32.dll", ms=0)           # 10 s before the record: older owner
    assert r.reads == [] and r.pipe.stats["resume_deferred"] == 1


def test_deferred_resume_dropped_when_process_stops_first():
    r = Rig(live="x")
    r.load(100, "notepad.exe", "ntdll.dll", "kernel32.dll")
    r.pipe.on_process_stopped(100, at(5))
    r.start()
    assert r.reads == []


def test_equal_live_text_no_alert_on_resume_and_timers():
    r = Rig(live="notepad.exe")
    r.start()
    r.load(100, "notepad.exe", "ntdll.dll", "kernel32.dll")
    r.clock.advance(6000)
    r.pipe.tick()
    assert r.alerts == [] and r.ids() == []
    assert r.pipe.stats["checkpoint_resume"] == 1 and r.pipe.stats["checkpoint_timer"] == 2


def test_suspended_start_plus_mismatch_alerts_with_both_signals():
    r = Rig(live="notepad.exe -enc AAAA")
    r.start(cmd="notepad.exe")
    r.load(100, "notepad.exe", "ntdll.dll")           # never resumes
    r.clock.advance(2500)
    r.pipe.tick()
    assert {"L1_MISMATCH", "L2_SUSPENDED_START"} <= set(r.ids())
    assert r.alerts[-1].score == 100


def test_process_stop_before_checkpoint_is_safe():
    r = Rig(live="whatever")
    r.start()
    r.pipe.on_process_stopped(100, at(50))
    r.clock.advance(6000)
    r.pipe.tick()
    assert r.alerts == [] and r.reads == [] and r.pipe.stats["checkpoint_skipped_stopped"] == 2


def test_unreadable_live_never_alerts():
    r = Rig(live=LiveCommandLine(None, error="open-failed-5"))
    r.start()
    r.load(100, "notepad.exe", "ntdll.dll", "kernel32.dll")
    assert r.ids() == ["L1_UNREADABLE"] and r.alerts == []


def test_rundown_process_gets_a_snapshot_not_a_creation_baseline():
    r = Rig(live="different")
    r.start(src="rundown")
    r.load(100, "notepad.exe", "ntdll.dll", "kernel32.dll")
    r.clock.advance(6000)
    r.pipe.tick()
    assert r.pipe.stats["rundown_snapshot"] == 1 and r.alerts == []   # never compared against a creation baseline
    assert r.pipe.stats["checkpoint_resume"] == 0


def test_child_spawn_feeds_layer3_of_the_parent():
    prof = [BehaviorProfile("notepad.exe", None, frozenset({K.FILE_WRITE}))]
    r = Rig(live="notepad.exe", profiles=prof)
    r.start(pid=100, image="notepad.exe", cmd="notepad.exe")
    r.pipe.on_process_started(make_record(pid=200, parent=100, image="cmd.exe", cmd="cmd.exe", created=at(500)))
    assert "L3_CHILD_SPAWN_UNEXPECTED" in r.ids() and r.alerts == []   # 25 alone: below threshold


def test_static_rules_run_after_the_path_delay():
    r = Rig(live="svchost.exe")
    r.start(image="svchost.exe", cmd="svchost.exe")
    r.clock.advance(400)
    r.pipe.tick()
    assert "L4_BAD_ARGS_FOR_IMAGE" in r.ids()


def test_image_path_event_arriving_before_start_is_applied():
    r = Rig()
    r.pipe.on_process_image(100, r"C:\Windows\System32\svchost.exe", T0)
    rec = r.start(image="svchost.exe", cmd="svchost.exe -k netsvcs")
    assert r.pipe.registry.get(rec.key).image_path == r"C:\Windows\System32\svchost.exe"


def test_image_path_event_arriving_after_start_is_applied():
    r = Rig()
    rec = r.start(image="svchost.exe", cmd="svchost.exe -k netsvcs")
    r.pipe.on_process_image(100, r"C:\Windows\System32\svchost.exe", at(20))
    assert r.pipe.registry.get(rec.key).image_path == r"C:\Windows\System32\svchost.exe"


def test_pid_reuse_checkpoint_does_not_cross_processes():
    r = Rig(live="other.exe")
    old = r.start(pid=100, cmd="notepad.exe")
    r.pipe.on_process_stopped(100, at(10))
    r.clock.advance(100)
    new = make_record(pid=100, cmd="other.exe", created=r.clock())
    r.pipe.on_process_started(new)
    r.clock.advance(6000)
    r.pipe.tick()
    assert r.alerts == []                       # old record skipped (stopped); new one matches its own baseline


def sysmon_ev(pid=100, cmd="notepad.exe", image=r"C:\Windows\System32\notepad.exe", orig="notepad.exe", ms=0, parent=10):
    from argspoof.models import SysmonCreateEvent
    return SysmonCreateEvent(pid, "{3b9eb7bc-0000-0000-0000-000000000001}", image, cmd, parent, "parent.exe -x", orig,
                             "HOST\\user", "High", "SHA256=AA", at(ms))


def test_sysmon_event_before_start_is_applied_when_the_process_appears():
    r = Rig()
    r.pipe.on_sysmon_create(sysmon_ev(cmd="notepad.exe -nop"))
    assert r.pipe.stats["sysmon_deferred"] == 1
    rec = r.start(cmd="notepad.exe -nop")
    got = r.pipe.registry.get(rec.key)
    assert got.sysmon_command_line == "notepad.exe -nop" and got.original_file_name == "notepad.exe"
    assert got.image_path == r"C:\Windows\System32\notepad.exe" and got.user == "HOST\\user"


def test_sysmon_event_after_start_is_applied_even_if_the_process_already_exited():
    r = Rig()
    rec = r.start(cmd="x.exe -enc AAAA")
    r.pipe.on_process_stopped(100, at(20))
    r.pipe.on_sysmon_create(sysmon_ev(cmd="x.exe -nop", ms=5))        # short-lived: Sysmon event arrives after the end
    assert r.pipe.registry.get(rec.key).sysmon_command_line == "x.exe -nop"
    # two independent kernel sources disagree: enough on its own (70), even though no live PEB is left to read
    assert r.ids() == ["L1_BASELINE_DISAGREE"] and len(r.alerts) == 1 and r.alerts[0].score == 70


def test_baseline_disagreement_plus_live_mismatch_raises_alert_with_enriched_info():
    r = Rig(live="x.exe -enc AAAA")                                     # kernel logger value was read late and is spoofed
    r.start(image="x.exe", cmd="x.exe -enc AAAA")
    r.pipe.on_sysmon_create(sysmon_ev(cmd="x.exe -nop", image=r"C:\Windows\System32\x.exe"))
    r.load(100, "x.exe", "ntdll.dll", "kernel32.dll")
    assert {"L1_BASELINE_DISAGREE", "L1_MISMATCH"} <= set(r.ids())
    a = r.alerts[-1]
    assert a.score == 100 and a.info["sysmon_command_line"] == "x.exe -nop" and a.info["integrity"] == "High"
    assert a.info["hashes"] == "SHA256=AA" and a.info["original_file_name"] == "notepad.exe"


def test_sysmon_original_file_name_triggers_masquerade_check():
    r = Rig()
    r.start(image="svchost.exe", cmd="svchost.exe -k netsvcs")
    r.pipe.on_sysmon_create(sysmon_ev(cmd="svchost.exe -k netsvcs", image=r"C:\Windows\System32\svchost.exe",
                                      orig="PowerShell.EXE"))
    assert "L4_IMAGE_MASQUERADE" in r.ids()


def test_sysmon_event_from_a_different_process_with_the_same_pid_is_not_applied():
    r = Rig()
    rec = r.start(cmd="a.exe")
    r.pipe.on_sysmon_create(sysmon_ev(cmd="b.exe", ms=60_000))        # a minute later: a different process
    assert r.pipe.registry.get(rec.key).sysmon_command_line is None and r.pipe.stats["sysmon_deferred"] == 1


def test_process_tampering_signal_for_a_known_process():
    from argspoof.models import SysmonTamperEvent
    r = Rig()
    r.start(image="svchost.exe", cmd="svchost.exe -k x")
    r.pipe.on_sysmon_tamper(SysmonTamperEvent(100, "{g}", r"C:\Windows\System32\svchost.exe", "Image is replaced", at(50)))
    s = [x for x in r.signals if x.id == "L2_PROCESS_TAMPERING"]
    assert len(s) == 1 and s[0].weight == 60 and "Image is replaced" in s[0].detail


def test_process_tampering_for_unknown_process_is_counted_not_crashing():
    from argspoof.models import SysmonTamperEvent
    r = Rig()
    r.pipe.on_sysmon_tamper(SysmonTamperEvent(999, "{g}", "x.exe", "Image is replaced", at(50)))
    assert r.pipe.stats["sysmon_tamper_unknown_process"] == 1 and r.signals == []


def test_demand_checkpoint_runs_when_another_layer_fires():
    r = Rig(live="notepad.exe -enc AAAA")
    r.start(cmd="notepad.exe")
    from argspoof.models import OpenProcessEvent
    r.pipe.on_open_process(OpenProcessEvent(10, 100, 0x38, at(100)))
    assert "L2_REMOTE_WRITE_EARLY" in r.ids() and "L1_MISMATCH" in r.ids()
    assert r.pipe.stats["checkpoint_demand"] == 1 and r.alerts[-1].score == 100


def test_open_process_before_the_start_event_is_replayed():
    from argspoof.models import OpenProcessEvent
    r = Rig(live="notepad.exe -enc AAAA")
    r.pipe.on_open_process(OpenProcessEvent(10, 100, 0x1038, at(10)))   # audit session wins the race
    assert r.ids() == [] and r.pipe.stats["open_deferred"] == 1
    r.start(cmd="notepad.exe", created=at(20))
    assert "L2_REMOTE_WRITE_EARLY" in r.ids() and r.pipe.stats["open_deferred_resolved"] == 1


def test_open_process_for_an_untracked_pid_is_dropped_on_stop():
    from argspoof.models import OpenProcessEvent
    r = Rig()
    r.pipe.on_open_process(OpenProcessEvent(10, 100, 0x1038, at(10)))
    r.pipe.on_process_stopped(100, at(20))
    r.start(cmd="notepad.exe", created=at(20))
    assert r.ids() == [] and r.pipe.stats["open_deferred_resolved"] == 0


def test_periodic_recheck_fires_repeatedly_for_a_long_lived_process():
    r = Rig()
    r.start()
    r.clock.advance(240_000)                     # far beyond the 1.3x jitter ceiling of the 120 s default
    r.pipe.tick()
    assert r.pipe.stats["checkpoint_recheck"] == 1
    r.clock.advance(200_000)
    r.pipe.tick()
    assert r.pipe.stats["checkpoint_recheck"] == 2


def test_periodic_recheck_catches_an_edit_that_happens_after_both_fixed_checkpoints():
    r = Rig(live="notepad.exe")
    r.start(cmd="notepad.exe")
    r.load(100, "notepad.exe", "ntdll.dll", "kernel32.dll")
    r.clock.advance(6000)
    r.pipe.tick()
    assert r.ids() == []                         # 0.5 s and 5 s checkpoints saw the original string
    r.live = "notepad.exe -enc AAAA"             # spoofed later, as a real attacker would
    r.clock.advance(240_000)
    r.pipe.tick()
    assert "L1_MISMATCH" in r.ids()


def test_periodic_recheck_stops_for_a_stopped_process():
    r = Rig()
    r.start()
    r.pipe.on_process_stopped(100, at(10))
    r.clock.advance(240_000)
    r.pipe.tick()
    assert r.reads == [] and r.pipe.stats["checkpoint_recheck"] == 0


def test_periodic_recheck_can_be_disabled():
    r = Rig(cfg=DetectorConfig(periodic_recheck_ms=0))
    r.start()
    r.clock.advance(600_000)
    r.pipe.tick()
    assert r.pipe.stats["checkpoint_recheck"] == 0 and r.pipe.stats["checkpoint_timer"] == 2


def test_rundown_process_snapshot_then_changed_alerts():
    r = Rig(live="notepad.exe")
    r.start(src="rundown")
    r.clock.advance(600)
    r.pipe.tick()
    assert r.pipe.stats["rundown_snapshot"] == 1 and r.ids() == []
    r.live = "notepad.exe -enc AAAA"
    r.clock.advance(240_000)
    r.pipe.tick()
    assert r.ids() == ["L1_RUNDOWN_CHANGED"] and r.pipe.stats["checkpoint_rundown"] == 1


def test_rundown_process_with_a_stable_command_line_never_alerts():
    r = Rig(live="notepad.exe")
    r.start(src="rundown")
    for _ in range(3):
        r.clock.advance(240_000)
        r.pipe.tick()
    assert r.ids() == [] and r.pipe.stats["rundown_snapshot"] == 1


def test_rundown_change_respects_known_rewriters():
    force_v1 = r"C:\Windows\System32\conhost.exe 0xffffffff -ForceV1"
    r = Rig(live=force_v1)
    r.start(src="rundown", image="conhost.exe", cmd=force_v1)
    r.clock.advance(600)
    r.pipe.tick()
    r.live = r"C:\Windows\System32\conhost.exe 0x4"       # the benign self-rewrite observed on a healthy host
    r.clock.advance(240_000)
    r.pipe.tick()
    assert r.ids() == []


def test_async_sink_delivers_everything_on_close():
    r = Rig(live="notepad.exe -enc AAAA", sink_async=True)
    r.start(cmd="notepad.exe -nop")
    r.load(100, "notepad.exe", "ntdll.dll", "kernel32.dll")
    assert r.pipe.stats["alerts"] == 1            # fusion runs inline; only delivery is deferred
    r.pipe.close()
    assert [s.id for s in r.signals] == ["L1_MISMATCH"] and [a.score for a in r.alerts] == [70]
