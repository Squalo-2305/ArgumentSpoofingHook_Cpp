"""Layer 2: suspended-start detection and remote-handle access.

A process that was created suspended has only its exe and ntdll mapped until someone resumes it; the first
image load after that is the *resume* signal. Handles returned by CreateProcess are not reported by the
OpenProcess audit provider (verified), so the Kernel-Audit-API-Calls session only shows *explicit* OpenProcess
calls — which is exactly what an argument spoofer does before touching the PEB.
"""
from __future__ import annotations

import ntpath
import threading
from datetime import datetime, timedelta

from argspoof.config import DetectorConfig
from argspoof.models import ImageLoadEvent, OpenProcessEvent, ProcessKey, ProcessRecord, Signal
from argspoof.registry import ProcessRegistry

PROCESS_VM_WRITE = 0x20
# Mapped by the kernel/loader before the initial thread runs. (WoW64 modules: assumed, verify in lab.)
PRE_RUN_IMAGES = frozenset({"ntdll.dll", "wow64.dll", "wow64win.dll", "wow64cpu.dll"})
ORPHAN_STATE_SECONDS = 10


class _State:
    __slots__ = ("first_seen", "key", "creation", "created", "exe_seen", "resumed", "resumed_at",
                 "suspended_emitted")

    def __init__(self, first_seen: datetime):
        self.first_seen = first_seen
        self.key: ProcessKey | None = None
        self.creation = False
        self.created: datetime | None = None
        self.exe_seen = False
        self.resumed = False
        self.resumed_at: datetime | None = None
        self.suspended_emitted = False


class Layer2:
    def __init__(self, registry: ProcessRegistry, cfg: DetectorConfig):
        self._reg = registry
        self._cfg = cfg
        self._states: dict[int, _State] = {}
        self._emitted: set[tuple[ProcessKey, str]] = set()
        self._lock = threading.Lock()

    def forget(self, key: ProcessKey) -> None:
        with self._lock:
            self._emitted = {x for x in self._emitted if x[0] != key}

    def _window(self) -> timedelta:
        return timedelta(milliseconds=self._cfg.suspended_process_window_ms)

    def _once(self, key: ProcessKey, sid: str) -> bool:
        """True the first time this signal is produced for a process (the ETW log stays readable)."""
        with self._lock:
            if (key, sid) in self._emitted:
                return False
            self._emitted.add((key, sid))
            return True

    def on_process_started(self, r: ProcessRecord) -> None:
        with self._lock:
            st = self._states.get(r.key.pid)
            if st is not None and (st.key is not None or (r.created_utc - st.first_seen).total_seconds() > 2):
                st = None  # stale state of a previous process that used this pid
            if st is None:
                st = _State(r.created_utc)
                self._states[r.key.pid] = st
            st.key, st.creation, st.created = r.key, r.baseline_source == "creation", r.created_utc

    def on_process_stopped(self, pid: int) -> None:
        with self._lock:
            self._states.pop(pid, None)

    def on_image_load(self, e: ImageLoadEvent) -> bool:
        """Returns True exactly once per process: the first image beyond exe + pre-run modules (the resume).

        The exe is recognised by its *own* file name from the registry, not by "the first image that is not ntdll":
        a shim/apphelp image loading before the exe would otherwise consume the exe slot, mark the process resumed
        and silently suppress L2_SUSPENDED_START. When no record exists yet (image events can win the race against
        the kernel-logger start event) the previous heuristic is the only option left."""
        base = ntpath.basename(e.image_path).lower()
        with self._lock:
            st = self._states.get(e.pid)
            if st is None:
                st = self._states[e.pid] = _State(e.at_utc)
            if st.resumed or base in PRE_RUN_IMAGES:
                return False
            if not st.exe_seen:
                rec = self._reg.get_by_pid(e.pid)
                st.exe_seen = (ntpath.basename(rec.image_path).lower() == base) if rec is not None \
                    else (base not in PRE_RUN_IMAGES)
                return False
            st.resumed = True
            st.resumed_at = e.at_utc
            return True

    def on_tick(self, now: datetime) -> list[Signal]:
        out: list[Signal] = []
        with self._lock:
            for pid, st in list(self._states.items()):
                if st.key is None:
                    if (now - st.first_seen).total_seconds() > ORPHAN_STATE_SECONDS:
                        del self._states[pid]  # events for a process we never saw start (pre-existing / dropped)
                    continue
                if st.creation and not st.resumed and not st.suspended_emitted and now - st.created >= self._window():
                    st.suspended_emitted = True
                    out.append(Signal(st.key, "L2_SUSPENDED_START", self._cfg.weight("L2_SUSPENDED_START"),
                                      f"only exe+ntdll mapped {int((now - st.created).total_seconds() * 1000)} ms "
                                      f"after creation", now))
        return out

    def on_open_process(self, e: OpenProcessEvent) -> list[Signal]:
        """Every explicit OpenProcess carrying PROCESS_VM_WRITE against a tracked process.

        The parent inside the suspended window is the classic injection shape (`L2_REMOTE_WRITE_EARLY`, 50);
        anything else — the parent after the window, or a process that is not the parent at all (detached
        injector) — is supporting evidence (`L2_REMOTE_WRITE`, 40). CreateProcess' own handle is not reported by
        this provider (verified), so a handle seen here was requested on purpose."""
        if not e.desired_access & PROCESS_VM_WRITE:
            return []
        rec = self._reg.get_by_pid(e.target_pid)
        if rec is None or rec.baseline_source != "creation" or e.source_pid == e.target_pid:
            return []
        with self._lock:
            st = self._states.get(e.target_pid)
            # Compare the *event* clock, not the delivery clock: the audit and image-load sessions arrive in
            # different orders, so what matters is whether the handle was taken before the child ran.
            resumed_before = bool(st and st.resumed and st.resumed_at and st.resumed_at <= e.at_utc)
        access = f"0x{e.desired_access:x}"
        early = (e.source_pid == rec.parent_pid and not resumed_before
                 and e.at_utc - rec.created_utc <= self._window())
        if early:
            if not self._once(rec.key, "L2_REMOTE_WRITE_EARLY"):
                return []
            who, when = "parent", "before it ran"
        else:
            if not self._once(rec.key, "L2_REMOTE_WRITE"):
                return []
            who = "parent" if e.source_pid == rec.parent_pid else f"non-parent pid {e.source_pid}"
            when = "after it started running" if resumed_before else "before it ran"
        sid = "L2_REMOTE_WRITE_EARLY" if early else "L2_REMOTE_WRITE"
        out = [Signal(rec.key, sid, self._cfg.weight(sid),
                      f"{who} opened target with access {access} {when}", e.at_utc)]
        if rec.image_basename in {p.lower() for p in self._cfg.sensitive_processes} \
                and self._once(rec.key, "L2_WRITE_SENSITIVE_TARGET"):
            out.append(Signal(rec.key, "L2_WRITE_SENSITIVE_TARGET", self._cfg.weight("L2_WRITE_SENSITIVE_TARGET"),
                              f"target is sensitive process {rec.image_basename}", e.at_utc))
        return out
