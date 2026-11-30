from datetime import datetime, timedelta, timezone

from argspoof.models import ProcessKey, ProcessRecord, Signal

T0 = datetime(2026, 10, 31, 8, 0, 0, tzinfo=timezone.utc)


class FakeClock:
    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, ms):
        self.now += timedelta(milliseconds=ms)
        return self.now


def at(ms):
    return T0 + timedelta(milliseconds=ms)


def make_record(pid=100, parent=10, image="notepad.exe", cmd="notepad.exe", created=T0, src="creation"):
    return ProcessRecord(ProcessKey(pid, created), parent, image, cmd, created, src)


def make_signal(key, sid, weight, when=T0):
    return Signal(key, sid, weight, "", when)
