from argspoof.registry import ProcessRegistry
from helpers import FakeClock, at, make_record


def make(ttl=3600):
    clock = FakeClock()
    return ProcessRegistry(ttl, clock), clock


def test_pid_reuse_creates_separate_records():
    reg, _ = make()
    r1, r2 = make_record(pid=5, created=at(0)), make_record(pid=5, created=at(2000))
    reg.on_start(r1)
    reg.on_stop(5, at(1000))
    reg.on_start(r2)
    assert len(reg) == 2
    assert reg.get_by_pid(5) == r2 and reg.get(r1.key) == r1


def test_stop_marks_newest_record_only():
    reg, _ = make()
    r1, r2 = make_record(pid=5, created=at(0)), make_record(pid=5, created=at(2000))
    reg.on_start(r1)
    reg.on_start(r2)
    reg.on_stop(5, at(3000))
    assert reg.is_stopped(r2.key) and not reg.is_stopped(r1.key)


def test_stale_duplicate_stop_is_ignored():
    reg, _ = make()
    r = make_record(pid=5, created=at(2000))
    reg.on_start(r)
    reg.on_stop(5, at(1000))  # predates the record: belongs to an older process with the same pid
    assert not reg.is_stopped(r.key)


def test_stopped_record_evicted_after_grace():
    reg, clock = make()
    r = make_record(pid=5)
    reg.on_start(r)
    reg.on_stop(5, at(10))
    assert reg.evict() == []  # still within grace: late events can be resolved
    clock.advance(11_000)
    assert reg.evict() == [r.key] and len(reg) == 0 and reg.get_by_pid(5) is None


def test_ttl_expiry_evicts_without_stop():
    reg, clock = make(ttl=60)
    r = make_record(pid=7)
    reg.on_start(r)
    clock.advance(61_000)
    assert reg.evict() == [r.key]


def test_unknown_pid_and_key():
    reg, _ = make()
    assert reg.get_by_pid(999) is None and reg.is_stopped(make_record(pid=999).key)


def test_set_image_path_replaces_record():
    reg, _ = make()
    r = make_record(image="svchost.exe")
    reg.on_start(r)
    reg.set_image_path(r.key, r"C:\Windows\System32\svchost.exe")
    assert reg.get(r.key).image_path == r"C:\Windows\System32\svchost.exe"
