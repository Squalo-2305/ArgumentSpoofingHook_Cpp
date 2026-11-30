"""ETW sensors (pywintrace). Four real-time sessions feed one bounded queue; one worker thread dispatches.

Verified on this machine: with default buffering real-time delivery lags ~1.6 s; a flusher thread calling
ControlTrace(FLUSH) every ~15-20 ms brings it to ~35 ms. Callbacks never do work: they only enqueue.

Required sessions: NT Kernel Logger (process start/end WITH CommandLine) and Kernel-Process (image loads, full
image path). Optional (layer degraded with a warning if they cannot start): Kernel-Network (Layer 3 network),
Kernel-Audit-API-Calls (Layer 2 OpenProcess evidence).
"""
from __future__ import annotations

import ctypes
import logging
import queue
import threading
import time
from typing import Any, Callable

import etw
import etw.evntrace as et

from argspoof.config import DetectorConfig
from argspoof.sensors import parse

log = logging.getLogger("argspoof.etw")

KERNEL_LOGGER = "NT Kernel Logger"
SESSION_PROC = "ArgSpoofDetectorProc"
SESSION_NET = "ArgSpoofDetectorNet"
SESSION_AUDIT = "ArgSpoofDetectorAudit"
SESSION_SYSMON = "ArgSpoofDetectorSysmon"
GUID_SYSMON = "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"  # Microsoft-Windows-Sysmon
SYSMON_EVENT_IDS = [1, 25]          # ProcessCreate (second baseline), ProcessTampering
FAST_SESSIONS = frozenset({KERNEL_LOGGER, SESSION_PROC, SESSION_SYSMON})
GUID_KERNEL_LOGGER = "{9E814AAD-3204-11D2-9A82-006008A86939}"   # SystemTraceControlGuid
GUID_KERNEL_PROCESS = "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"
GUID_KERNEL_NETWORK = "{7DD42A49-5329-4832-8DFD-43D979153A88}"
GUID_AUDIT_API = "{E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23}"
SYSTEM_PROCESS_KW_GENERAL = 0x1
KP_KEYWORDS = 0x10 | 0x40           # PROCESS | IMAGE
KP_EVENT_IDS = [1, 5]               # ProcessStart (full image path), ImageLoad; drops stop (2) and unload (6)
# Kernel-Network ids from the provider manifest: 12/28 TCPv4/v6 "Connection attempted", 15/31 "Connection established".
# Data send/receive/UDP events dominate volume and are not needed to know that a process uses the network.
NET_CONNECT_EVENT_IDS = [12, 15, 28, 31]
AUDIT_EVENT_IDS = [5]               # OpenProcess only (id 6 is OpenThread)
EVENT_TRACE_CONTROL_FLUSH = 3
ERROR_ALREADY_EXISTS = 183
SMALL_BUFFER_KB = 64


def ensure_elevated() -> None:
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError("ETW kernel sessions need Administrator rights: run from an elevated terminal")


def sysmon_running() -> bool:
    """True when the Sysmon driver service is running (default names SysmonDrv / Sysmon64 / Sysmon)."""
    import subprocess
    for svc in ("SysmonDrv", "Sysmon64", "Sysmon"):
        try:
            out = subprocess.run(["sc", "query", svc], capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        if "RUNNING" in out:
            return True
    return False


def stop_session_by_name(name: str) -> bool:
    """Stop a (possibly stale) session by name. True if something was stopped."""
    props = etw.etw.TraceProperties()
    return et.ControlTraceW(et.TRACEHANDLE(0), name, props.get(), et.EVENT_TRACE_CONTROL_STOP) == 0


def kernel_logger_is_stale_ours() -> bool:
    """ETW sessions outlive their process, so a killed detector leaves "NT Kernel Logger" running. Recognise our own
    leftover by its exact fingerprint (64 KB buffers, process flag only, real-time, no log file) so a restart does
    not need manual cleanup; any other tool's session is left alone."""
    props = etw.etw.TraceProperties()
    if et.ControlTraceW(et.TRACEHANDLE(0), KERNEL_LOGGER, props.get(), et.EVENT_TRACE_CONTROL_QUERY) != 0:
        return False
    c = props.get().contents
    return (c.BufferSize == SMALL_BUFFER_KB and c.EnableFlags == SYSTEM_PROCESS_KW_GENERAL
            and c.LogFileNameOffset == 0 and bool(c.LogFileMode & 0x100))


class EtwSensor:
    """`sink` needs: on_process_started(r), on_process_stopped(pid, at), on_process_image(pid, path, at),
    on_image_loaded(e), on_open_process(e), on_behavior(e)."""

    def __init__(self, sink: Any, cfg: DetectorConfig, force_stop_kernel_logger: bool = False):
        self._sink, self._cfg = sink, cfg
        self._force = force_stop_kernel_logger
        self._q: queue.Queue = queue.Queue(maxsize=cfg.queue_size)
        self._sessions: list[tuple[Any, str]] = []
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._devmap: dict[str, str] = {}
        self.dropped = 0
        self.errors = 0
        self.disabled: list[str] = []
        self.events_seen = 0

    # ---- lifecycle --------------------------------------------------------------------------------------------
    def _make(self, name: str, guid: str, keywords: int | None, ids: list[int] | None = None):
        prov = etw.ProviderInfo(name, etw.GUID(guid), any_keywords=keywords) if keywords is not None \
            else etw.ProviderInfo(name, etw.GUID(guid))
        src = {"kl": "kl", "proc": "kp", "net": "kn", "audit": "au", "sysmon": "sy"}
        # event_id_filters are applied by pywintrace BEFORE its (slow, pure-Python) TDH field parsing: dropping
        # events we never use is what keeps the required sessions from queueing behind noise (measured: queue depth
        # 5270 and image-load lag of 1-1.7 s without filters).
        return etw.ETW(providers=[prov], event_callback=self._callback(src[name.split(":")[0]]),
                       session_name=name.split(":")[1], ring_buf_size=SMALL_BUFFER_KB, ignore_exists_error=False,
                       event_id_filters=ids)

    def _callback(self, source: str) -> Callable:
        def cb(tufo):
            try:
                self._q.put_nowait((source, tufo[1]))
            except queue.Full:
                try:
                    self._q.get_nowait()  # drop oldest, keep newest
                except queue.Empty:
                    pass
                self.dropped += 1
                try:
                    self._q.put_nowait((source, tufo[1]))
                except queue.Full:
                    pass
        return cb

    def start(self) -> None:
        ensure_elevated()
        self._devmap = parse.build_device_map()
        for stale in (SESSION_PROC, SESSION_NET, SESSION_AUDIT, SESSION_SYSMON):
            stop_session_by_name(stale)
        if self._force:
            stop_session_by_name(KERNEL_LOGGER)
        elif kernel_logger_is_stale_ours():
            log.warning("found a leftover NT Kernel Logger session from a previous detector run; stopping it")
            stop_session_by_name(KERNEL_LOGGER)
        plan = [  # (label, name, guid, keywords, required, event ids kept)
            ("kl", f"kl:{KERNEL_LOGGER}", GUID_KERNEL_LOGGER, SYSTEM_PROCESS_KW_GENERAL, True, None),
            ("proc", f"proc:{SESSION_PROC}", GUID_KERNEL_PROCESS, KP_KEYWORDS, True, KP_EVENT_IDS),
            ("net", f"net:{SESSION_NET}", GUID_KERNEL_NETWORK, None, False, NET_CONNECT_EVENT_IDS),
            ("audit", f"audit:{SESSION_AUDIT}", GUID_AUDIT_API, 0xFFFFFFFFFFFFFFFF, False, AUDIT_EVENT_IDS),
        ]
        if self._cfg.sysmon_enabled:
            if sysmon_running():
                plan.append(("sysmon", f"sysmon:{SESSION_SYSMON}", GUID_SYSMON, 0xFFFFFFFFFFFFFFFF, False, SYSMON_EVENT_IDS))
            else:
                self.disabled.append("sysmon")
                log.warning("Sysmon is not running: second-baseline cross-check, OriginalFileName and tampering "
                            "signals are unavailable")
        try:
            for label, name, guid, kw, required, ids in plan:
                s = self._make(name, guid, kw, ids)
                try:
                    s.start()
                except OSError as exc:
                    if required:
                        hint = ""
                        if label == "kl" and getattr(exc, "winerror", None) == ERROR_ALREADY_EXISTS:
                            hint = (' (another tool holds "NT Kernel Logger"; stop it with '
                                    '`logman stop "NT Kernel Logger" -ets` or pass --force-stop-kernel-logger)')
                        raise RuntimeError(f"required ETW session {name.split(':')[1]} failed to start: {exc}{hint}") from exc
                    self.disabled.append(label)
                    log.warning("optional ETW session %s unavailable (%s): the related layer is degraded", label, exc)
                    continue
                self._sessions.append((s, name.split(":")[1]))
        except Exception:
            self.stop()
            raise
        self._stop.clear()
        for fn, nm in ((self._flusher, "etw-flush"), (self._worker, "etw-dispatch")):
            t = threading.Thread(target=fn, name=nm, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=2)
        self._threads.clear()
        for s, name in reversed(self._sessions):
            try:
                s.stop()
            except Exception as exc:  # never leave the loop half-stopped
                log.warning("stopping %s: %s", name, exc)
                stop_session_by_name(name)
        self._sessions.clear()

    # ---- threads ----------------------------------------------------------------------------------------------
    def _flusher(self) -> None:
        interval = self._cfg.etw_flush_ms / 1000
        n = 0
        while not self._stop.is_set():
            # the baseline sources (kernel logger, kernel-process, sysmon) are flushed every cycle,
            # the optional network/audit sessions every 4th cycle: keeps the baseline path fast
            for s, name in self._sessions:
                if name not in FAST_SESSIONS and n % 4:
                    continue
                try:
                    et.ControlTraceW(s.provider.session_handle, name, s.properties.get(), EVENT_TRACE_CONTROL_FLUSH)
                except Exception:
                    self.errors += 1
            n += 1
            time.sleep(interval)

    def _worker(self) -> None:
        while not self._stop.is_set() or not self._q.empty():
            try:
                source, ev = self._q.get(timeout=0.1)
            except queue.Empty:
                continue
            self.events_seen += 1
            try:
                self._dispatch(source, ev)
            except Exception:
                self.errors += 1
                log.exception("dispatch failed for %s event", source)

    def _dispatch(self, source: str, ev: dict) -> None:
        task = ev.get("Task Name", "")
        if source == "kl" and task == "PROCESS":
            op = parse.opcode(ev)
            if op in (parse.OPCODE_START, parse.OPCODE_DCSTART):
                self._sink.on_process_started(parse.to_process_record(ev))
            elif op == parse.OPCODE_END:
                self._sink.on_process_stopped(parse.parse_int(ev["ProcessId"]), parse.header_time(ev))
        elif source == "kp":
            if task == "PROCESSSTART":
                pid, path, at = parse.to_process_image(ev, self._devmap)
                self._sink.on_process_image(pid, path, at)
            elif task == "IMAGELOAD":
                self._sink.on_image_loaded(parse.to_image_load(ev, self._devmap))
        elif source == "kn":
            b = parse.to_network_behavior(ev)
            if b is not None:
                self._sink.on_behavior(b)
        elif source == "au":
            o = parse.to_open_process(ev)
            if o is not None:
                self._sink.on_open_process(o)
        elif source == "sy":
            created = parse.to_sysmon_create(ev)
            if created is not None:
                self._sink.on_sysmon_create(created)
                return
            tampered = parse.to_sysmon_tamper(ev)
            if tampered is not None:
                self._sink.on_sysmon_tamper(tampered)
