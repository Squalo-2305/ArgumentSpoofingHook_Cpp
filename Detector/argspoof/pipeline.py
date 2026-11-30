"""DetectionPipeline: wires the registry, the four layers and the fusion engine. No Win32; fully testable with
synthetic events, a fake clock and a stub live reader."""
from __future__ import annotations

import dataclasses
import heapq
import itertools
import queue
import random
import threading
import time
from collections import Counter
from datetime import datetime, timedelta
from typing import Callable, Sequence

from argspoof.config import DetectorConfig
from argspoof.fusion import FusionEngine
from argspoof.layers import l1_checkpoint, l4_static
from argspoof.layers.l1_checkpoint import LiveCommandLine
from argspoof.layers.l2_suspended import PROCESS_VM_WRITE, Layer2
from argspoof.layers.l3_behavior import BehaviorProfile, Layer3
from argspoof.models import (Alert, BehaviorEvent, BehaviorKind, ImageLoadEvent, OpenProcessEvent, ProcessKey,
                             ProcessRecord, Signal, SysmonCreateEvent, SysmonTamperEvent)
from argspoof.registry import ProcessRegistry

L4_DELAY_MS = 300         # give the full image path (Kernel-Process event) time to arrive before static rules
EVICT_EVERY_SECONDS = 10
PATH_MATCH_SECONDS = 5
IMAGE_BEFORE_START_TOLERANCE_S = 2.0
SYSMON_MATCH_SECONDS = 5.0
OPEN_MATCH_SECONDS = 5.0
PENDING_OPEN_MAX = 8     # a burst of VM_WRITE opens for one unknown pid is kept for the start-event replay
RUNDOWN_SNAPSHOT_MS = 500  # first read of a pre-existing process: baseline for L1_RUNDOWN_CHANGED
RECHECK_JITTER = (0.7, 1.3)  # unpredictable sampling: a spoofer cannot know when the next read lands


class DetectionPipeline:
    def __init__(self, cfg: DetectorConfig, clock: Callable[[], datetime],
                 live_reader: Callable[[int], LiveCommandLine], sink: Callable[[Alert], None],
                 profiles: Sequence[BehaviorProfile] = (), signal_sink: Callable[[Signal], None] | None = None,
                 registry_ttl_seconds: float = 86400, stop_grace_seconds: float = 10.0,
                 demand_async: bool = True, sink_async: bool = False):
        self.demand_async = demand_async  # tests set False to keep demand checkpoints deterministic
        self.cfg, self.clock, self.live_reader = cfg, clock, live_reader
        self.sink, self.signal_sink = sink, signal_sink
        # The sinks write files and print; calling them under the pipeline lock would stall the ETW worker thread.
        self._out: queue.Queue | None = queue.Queue() if sink_async else None
        self._writer: threading.Thread | None = None
        if self._out is not None:
            self._writer = threading.Thread(target=self._writer_loop, name="alert-writer", daemon=True)
            self._writer.start()
        self.registry = ProcessRegistry(registry_ttl_seconds, clock, stop_grace_seconds)
        self.l2 = Layer2(self.registry, cfg)
        self.l3 = Layer3(self.registry, cfg, list(profiles))
        self.fusion = FusionEngine(cfg, clock)
        self.stats: Counter = Counter()
        self.latencies_ms: dict[str, list[float]] = {"resume": [], "timer": [], "demand": []}
        self._lock = threading.RLock()
        self._heap: list = []
        self._seq = itertools.count()
        self._pending_paths: dict[int, tuple[str, datetime]] = {}
        self._pending_resume: dict[int, datetime] = {}
        self._pending_sysmon: dict[int, SysmonCreateEvent] = {}
        self._pending_open: dict[int, list[OpenProcessEvent]] = {}
        self._last_evict = clock()

    # ---- sensor-facing handlers (all thread-safe) -------------------------------------------------------------
    def on_process_started(self, r: ProcessRecord) -> None:
        run_resume = False
        with self._lock:
            self.stats["process_started_" + r.baseline_source] += 1
            self.registry.on_start(r)
            self.l2.on_process_started(r)
            resume_at = self._pending_resume.pop(r.key.pid, None)
            if resume_at is not None:
                self.stats["resume_deferred_resolved"] += 1
            run_resume = (resume_at is not None and r.baseline_source == "creation"
                          and abs((resume_at - r.created_utc).total_seconds()) < PATH_MATCH_SECONDS * 6)
            pending = self._pending_paths.pop(r.key.pid, None)
            if pending and abs((pending[1] - r.created_utc).total_seconds()) < PATH_MATCH_SECONDS:
                self.registry.set_image_path(r.key, pending[0])
            sysmon_ev = self._pending_sysmon.pop(r.key.pid, None)
            if sysmon_ev is not None and abs((sysmon_ev.at_utc - r.created_utc).total_seconds()) <= SYSMON_MATCH_SECONDS:
                self._apply_sysmon(r.key, sysmon_ev)
            # The audit session can deliver an OpenProcess before the kernel-logger start event: replay it now.
            for opened in self._pending_open.pop(r.key.pid, ()):
                if abs((opened.at_utc - r.created_utc).total_seconds()) <= OPEN_MATCH_SECONDS:
                    self.stats["open_deferred_resolved"] += 1
                    self._emit_all(self.l2.on_open_process(opened))
            now = self.clock()
            if r.baseline_source == "creation":
                for d in self.cfg.checkpoint_delays_ms:
                    self._schedule(now + timedelta(milliseconds=d), r.key, "timer")
                self.on_behavior(BehaviorEvent(r.parent_pid, BehaviorKind.CHILD_PROCESS, r.image_path, r.created_utc))
                if self.cfg.periodic_recheck_ms:
                    self._schedule(self._next_recheck(now), r.key, "recheck")
            elif self.cfg.periodic_recheck_ms:
                # No trustworthy baseline: take a snapshot of the live value and alert when it changes afterwards.
                self._schedule(now + timedelta(milliseconds=RUNDOWN_SNAPSHOT_MS), r.key, "rundown")
            self._schedule(now + timedelta(milliseconds=L4_DELAY_MS), r.key, "l4")
        if run_resume:
            self.stats["resume_detected"] += 1
            self.run_checkpoint(r.key, "resume")

    def on_process_image(self, pid: int, image_path: str, at_utc: datetime) -> None:
        """Full DOS image path from the Kernel-Process start event."""
        with self._lock:
            rec = self.registry.get_by_pid(pid)
            if rec and abs((at_utc - rec.created_utc).total_seconds()) < PATH_MATCH_SECONDS:
                self.registry.set_image_path(rec.key, image_path)
            else:
                self._pending_paths[pid] = (image_path, at_utc)

    def on_process_stopped(self, pid: int, at_utc: datetime) -> None:
        with self._lock:
            self.registry.on_stop(pid, at_utc)
            self.l2.on_process_stopped(pid)
            self._pending_paths.pop(pid, None)
            self._pending_open.pop(pid, None)
            if self._pending_resume.pop(pid, None) is not None:
                self.stats["resume_deferred_stopped"] += 1

    def on_sysmon_create(self, ev: SysmonCreateEvent) -> None:
        """Sysmon EID 1: independent second baseline. May arrive before or after the kernel-logger start event and
        may arrive after a short-lived process has already exited."""
        with self._lock:
            self.stats["sysmon_create"] += 1
            rec = self.registry.get_near(ev.pid, ev.at_utc, SYSMON_MATCH_SECONDS)
            if rec is not None:
                self._apply_sysmon(rec.key, ev)
            else:
                self._pending_sysmon[ev.pid] = ev
                self.stats["sysmon_deferred"] += 1

    def on_sysmon_tamper(self, ev: SysmonTamperEvent) -> None:
        """Sysmon EID 25: the image of a running process was replaced/locked (hollowing, herpaderping)."""
        with self._lock:
            rec = self.registry.get_by_pid(ev.pid)
            if rec is None:
                self.stats["sysmon_tamper_unknown_process"] += 1
                return
            self._emit_all([Signal(rec.key, "L2_PROCESS_TAMPERING", self.cfg.weight("L2_PROCESS_TAMPERING"),
                                   f"Sysmon ProcessTampering: {ev.kind} ({ev.image})", ev.at_utc)])

    def _apply_sysmon(self, key: ProcessKey, ev: SysmonCreateEvent) -> None:
        self.registry.set_sysmon(key, ev)
        rec = self.registry.get(key)
        if rec is None:
            return
        self.stats["sysmon_applied"] += 1
        self._emit_all(l1_checkpoint.baseline_disagree(rec, self.clock(), self.cfg))
        self._run_l4(key, self.clock())  # Sysmon adds OriginalFileName and the full image path

    def _run_l4(self, key: ProcessKey, now: datetime) -> None:
        rec = self.registry.get(key)
        if rec is not None:
            parent = self.registry.get_by_pid(rec.parent_pid)
            self._emit_all(l4_static.evaluate(rec, parent, self.cfg, now))

    def on_image_loaded(self, e: ImageLoadEvent) -> None:
        with self._lock:
            resumed = self.l2.on_image_load(e)
            rec = self.registry.get_by_pid(e.pid) if resumed else None
            # The start event is stamped when the first thread starts, i.e. slightly AFTER the image loads
            # (verified): only a record created seconds later is a newer process that reused the pid.
            if rec is not None and (rec.created_utc - e.at_utc).total_seconds() > IMAGE_BEFORE_START_TOLERANCE_S:
                rec = None
            if resumed:
                self.stats["resume_signalled"] += 1
                self.stats["resume_signalled_rec_known" if rec is not None else "resume_signalled_rec_unknown"] += 1
            if resumed and rec is None:
                # image loads (Kernel-Process session) can overtake the start event (kernel logger session)
                self._pending_resume[e.pid] = e.at_utc
                self.stats["resume_deferred"] += 1
        if rec is not None and rec.baseline_source == "creation":
            self.stats["resume_detected"] += 1
            self.run_checkpoint(rec.key, "resume")

    def on_open_process(self, e: OpenProcessEvent) -> None:
        with self._lock:
            out = self.l2.on_open_process(e)
            self._emit_all(out)
            if not out and e.desired_access & PROCESS_VM_WRITE and self.registry.get_by_pid(e.target_pid) is None:
                buf = self._pending_open.setdefault(e.target_pid, [])
                buf.append(e)
                del buf[:-PENDING_OPEN_MAX]
                self.stats["open_deferred"] += 1

    def on_behavior(self, e: BehaviorEvent) -> None:
        with self._lock:
            self._emit_all(self.l3.on_behavior(e))

    # ---- checkpoints and time-driven work ---------------------------------------------------------------------
    def _schedule(self, due: datetime, key: ProcessKey, kind: str) -> None:
        heapq.heappush(self._heap, (due, next(self._seq), key, kind))

    def _next_recheck(self, now: datetime) -> datetime:
        return now + timedelta(milliseconds=self.cfg.periodic_recheck_ms * random.uniform(*RECHECK_JITTER))

    def _reschedule_if_live(self, key: ProcessKey, kind: str) -> None:
        with self._lock:
            if self.registry.get(key) is not None and not self.registry.is_stopped(key):
                self._schedule(self._next_recheck(self.clock()), key, kind)

    def rundown_checkpoint(self, key: ProcessKey) -> None:
        """Snapshot a pre-existing process' live command line, then alert when it changes (L1_RUNDOWN_CHANGED)."""
        with self._lock:
            rec = self.registry.get(key)
            if rec is None or rec.baseline_source != "rundown" or self.registry.is_stopped(key):
                return
            snapshot = rec.rundown_snapshot
        live = self.live_reader(key.pid)
        with self._lock:
            cur = self.registry.get_by_pid(key.pid)
            if cur is None or cur.key != key:
                self.stats["rundown_pid_changed"] += 1
                return
            if snapshot is None:
                if live.text is not None:
                    self.registry.set_rundown_snapshot(key, live.text)
                    self.stats["rundown_snapshot"] += 1
            else:
                self.stats["checkpoint_rundown"] += 1
                self._emit_all(l1_checkpoint.rundown_changed(cur, snapshot, live, self.clock(), self.cfg))
            self._schedule(self._next_recheck(self.clock()), key, "rundown")

    def run_checkpoint(self, key: ProcessKey, reason: str = "timer") -> None:
        with self._lock:
            rec = self.registry.get(key)
            if rec is None or rec.baseline_source != "creation" or rec.creation_command_line is None:
                return
            if self.registry.is_stopped(key):
                self.stats["checkpoint_skipped_stopped"] += 1
                self.stats["checkpoint_skipped_stopped_" + reason] += 1
                return
        t0 = time.perf_counter()
        live = self.live_reader(key.pid)  # outside the lock: a slow read must not stall the ETW worker
        elapsed_ms = (time.perf_counter() - t0) * 1000
        with self._lock:
            cur = self.registry.get_by_pid(key.pid)
            if cur is None or cur.key != key:
                self.stats["checkpoint_pid_changed"] += 1
                return
            self.stats["checkpoint_" + reason] += 1
            self.latencies_ms.setdefault(reason, []).append(elapsed_ms)
            self._emit_all(l1_checkpoint.compare(rec, live, self.clock(), self.cfg))

    def tick(self, now: datetime | None = None) -> None:
        now = now or self.clock()
        due = []
        with self._lock:
            while self._heap and self._heap[0][0] <= now:
                due.append(heapq.heappop(self._heap))
        for _, _, key, kind in due:
            if kind == "timer":
                self.run_checkpoint(key, "timer")
            elif kind == "recheck":
                self.run_checkpoint(key, "recheck")
                self._reschedule_if_live(key, "recheck")
            elif kind == "rundown":
                self.rundown_checkpoint(key)
            elif kind == "l4":
                with self._lock:
                    self._run_l4(key, now)
        with self._lock:
            self._emit_all(self.l2.on_tick(now))
            if (now - self._last_evict).total_seconds() >= EVICT_EVERY_SECONDS:
                self._last_evict = now
                horizon = now - timedelta(seconds=EVICT_EVERY_SECONDS)
                self._pending_resume = {p: t for p, t in self._pending_resume.items() if t >= horizon}
                self._pending_paths = {p: v for p, v in self._pending_paths.items() if v[1] >= horizon}
                self._pending_sysmon = {p: v for p, v in self._pending_sysmon.items() if v.at_utc >= horizon}
                self._pending_open = {p: [e for e in v if e.at_utc >= horizon]
                                      for p, v in self._pending_open.items()}
                self._pending_open = {p: v for p, v in self._pending_open.items() if v}
                for key in self.registry.evict():
                    self.fusion.forget(key)
                    self.l3.forget(key)
                    self.l2.forget(key)

    # ---- signals -> fusion -> alerts --------------------------------------------------------------------------
    def _emit_all(self, signals: list[Signal]) -> None:
        demand: list[ProcessKey] = []
        for s in signals:
            fresh = not self.fusion.has(s.key, s.id)
            self._deliver("signal", s)
            self.stats["signal_" + s.id] += 1
            alert = self.fusion.add(s)
            if alert is not None:
                self.stats["alerts"] += 1
                self._deliver("alert", dataclasses.replace(alert, info=self._info(alert.key)))
            if fresh and s.weight > 0 and not s.id.startswith("L1_") and s.key not in demand:
                demand.append(s.key)
        for key in demand:  # another layer fired: re-read the live command line right now
            if self.demand_async:
                threading.Thread(target=self.run_checkpoint, args=(key, "demand"), daemon=True).start()
            else:
                self.run_checkpoint(key, "demand")

    def _deliver(self, kind: str, obj) -> None:
        if self._out is not None:
            self._out.put((kind, obj))
            return
        self._call_sink(kind, obj)

    def _call_sink(self, kind: str, obj) -> None:
        sink = self.sink if kind == "alert" else self.signal_sink
        if sink is not None:
            sink(obj)

    def _writer_loop(self) -> None:
        while True:
            item = self._out.get()
            if item is None:
                return
            try:
                self._call_sink(*item)
            except Exception:  # a broken sink must not kill detection
                self.stats["sink_errors"] += 1

    def close(self) -> None:
        """Flush and stop the delivery thread (no-op when the sinks run synchronously)."""
        if self._out is not None and self._writer is not None:
            self._out.put(None)
            self._writer.join(timeout=5)
            self._out, self._writer = None, None

    def _info(self, key: ProcessKey) -> dict:
        rec = self.registry.get(key)
        if rec is None:
            return {}
        info = {"image": rec.image_path, "creation_command_line": rec.creation_command_line,
                "parent_pid": rec.parent_pid, "baseline_source": rec.baseline_source,
                "created_utc": rec.created_utc.isoformat()}
        for name in ("sysmon_command_line", "parent_command_line", "original_file_name", "user", "integrity",
                     "hashes", "sysmon_guid"):
            value = getattr(rec, name)
            if value is not None:
                info[name] = value
        return info
