"""Thread-safe, pid-reuse-safe table of known processes."""
from __future__ import annotations

import dataclasses
import ntpath
import threading
from datetime import datetime, timedelta
from typing import Callable


class _Entry:
    __slots__ = ("record", "stopped_utc", "added_utc")

    def __init__(self, record, added_utc):
        self.record = record
        self.stopped_utc: datetime | None = None
        self.added_utc = added_utc


class ProcessRegistry:
    """Keyed by ProcessKey. Stopped entries linger for `stop_grace_seconds` so late events can still be resolved."""

    def __init__(self, ttl_seconds: float, clock: Callable[[], datetime], stop_grace_seconds: float = 10.0):
        self._ttl = timedelta(seconds=ttl_seconds)
        self._grace = timedelta(seconds=stop_grace_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self._by_key: dict = {}
        self._by_pid: dict[int, list] = {}

    def on_start(self, r) -> None:
        with self._lock:
            self._by_key[r.key] = _Entry(r, self._clock())
            self._by_pid.setdefault(r.key.pid, []).append(r.key)

    def on_stop(self, pid: int, at_utc: datetime) -> None:
        """Mark the newest live record of `pid` as stopped. A stop that predates the record is a stale duplicate."""
        with self._lock:
            for key in reversed(self._by_pid.get(pid, [])):
                e = self._by_key[key]
                if e.stopped_utc is None:
                    if at_utc >= e.record.created_utc:
                        e.stopped_utc = at_utc
                    return

    def get(self, key):
        with self._lock:
            e = self._by_key.get(key)
            return e.record if e else None

    def get_by_pid(self, pid: int):
        """Newest record of `pid` that has not stopped."""
        with self._lock:
            for key in reversed(self._by_pid.get(pid, [])):
                e = self._by_key[key]
                if e.stopped_utc is None:
                    return e.record
            return None

    def get_near(self, pid: int, at_utc: datetime, tolerance_seconds: float):
        """Newest record of `pid` (stopped or not) created within `tolerance_seconds` of `at_utc`. Needed to match
        late events (Sysmon) to short-lived processes that already ended."""
        with self._lock:
            for key in reversed(self._by_pid.get(pid, [])):
                rec = self._by_key[key].record
                if abs((rec.created_utc - at_utc).total_seconds()) <= tolerance_seconds:
                    return rec
        return None

    def is_stopped(self, key) -> bool:
        with self._lock:
            e = self._by_key.get(key)
            return e is None or e.stopped_utc is not None

    def set_image_path(self, key, image_path: str) -> None:
        with self._lock:
            e = self._by_key.get(key)
            if e:
                e.record = dataclasses.replace(e.record, image_path=image_path)

    def set_sysmon(self, key, ev) -> None:
        """Attach the Sysmon EID 1 view of a process (second baseline, original file name, user, hashes...)."""
        with self._lock:
            e = self._by_key.get(key)
            if e is None:
                return
            changes = dict(sysmon_command_line=ev.command_line, sysmon_guid=ev.guid,
                           original_file_name=ev.original_file_name, user=ev.user, integrity=ev.integrity,
                           hashes=ev.hashes, parent_command_line=ev.parent_command_line)
            if ev.image and ntpath.isabs(ev.image):
                changes["image_path"] = ev.image  # Sysmon reports the full path
            e.record = dataclasses.replace(e.record, **changes)

    def set_rundown_snapshot(self, key, text: str) -> None:
        with self._lock:
            e = self._by_key.get(key)
            if e:
                e.record = dataclasses.replace(e.record, rundown_snapshot=text)

    def __len__(self) -> int:
        with self._lock:
            return len(self._by_key)

    def evict(self) -> list:
        """Drop long-stopped and TTL-expired records; returns the evicted keys."""
        now = self._clock()
        removed = []
        with self._lock:
            for key, e in list(self._by_key.items()):
                gone = (e.stopped_utc is not None and now - e.stopped_utc >= self._grace) or now - e.added_utc >= self._ttl
                if gone:
                    removed.append(key)
                    del self._by_key[key]
                    lst = self._by_pid.get(key.pid, [])
                    if key in lst:
                        lst.remove(key)
                    if not lst:
                        self._by_pid.pop(key.pid, None)
        return removed
