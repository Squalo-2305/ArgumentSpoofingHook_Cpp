from argspoof.config import DetectorConfig
from argspoof.fusion import FusionEngine
from helpers import FakeClock, T0, make_record, make_signal

CFG = DetectorConfig.default()
KEY = make_record().key


def engine():
    clock = FakeClock()
    return FusionEngine(CFG, clock), clock


def s(sid, w, when=T0):
    return make_signal(KEY, sid, w, when)


def test_l1_mismatch_alone_alerts():
    f, _ = engine()
    a = f.add(s("L1_MISMATCH", 70))
    assert a is not None and a.score == 70


def test_l2_plus_l4_below_threshold():
    f, _ = engine()
    assert f.add(s("L2_SUSPENDED_START", 30)) is None
    assert f.add(s("L4_BAD_ARGS_FOR_IMAGE", 25)) is None


def test_l2_l3_l4_combination_alerts():
    f, _ = engine()
    f.add(s("L2_SUSPENDED_START", 30)), f.add(s("L4_BAD_ARGS_FOR_IMAGE", 25))
    a = f.add(s("L3_NET_UNEXPECTED", 35))
    assert a is not None and a.score == 90 and len(a.signals) == 3


def test_duplicate_signal_id_not_double_counted():
    f, _ = engine()
    f.add(s("L2_SUSPENDED_START", 30))
    assert f.add(s("L2_SUSPENDED_START", 30)) is None and f.has(KEY, "L2_SUSPENDED_START")


def test_score_capped_at_100():
    f, _ = engine()
    f.add(s("L1_MISMATCH", 70))
    a = f.add(s("L2_REMOTE_WRITE_EARLY", 50))
    assert a is not None and a.score == 100


def test_new_distinct_signal_raises_alert_again_but_same_score_does_not():
    f, _ = engine()
    assert f.add(s("L1_MISMATCH", 70)) is not None
    assert f.add(s("L1_BUFFER_MOVED", 30)) is not None       # 100
    assert f.add(s("L4_BAD_ARGS_FOR_IMAGE", 25)) is None      # still capped at 100: nothing new to say


def test_signals_outside_window_expire():
    f, clock = engine()
    f.add(s("L2_REMOTE_WRITE_EARLY", 50))
    clock.advance(61_000)
    assert f.add(s("L3_NET_UNEXPECTED", 35, clock())) is None  # 50 expired, only 35 left


def test_zero_weight_never_alerts_even_after_threshold():
    f, _ = engine()
    f.add(s("L1_MISMATCH", 70))
    assert f.add(s("L1_UNREADABLE", 0)) is None


def test_forget_clears_state():
    f, _ = engine()
    f.add(s("L1_MISMATCH", 70))
    f.forget(KEY)
    assert not f.has(KEY, "L1_MISMATCH")
