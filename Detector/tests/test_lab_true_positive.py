"""True-positive checks: the detector is fed the real technique, not synthetic events.

Two levels:

* the payload itself (`lab/peb_overwrite.py`) is verified on every run — no admin needed, the parent only touches
  its own suspended child;
* the end-to-end detection path (ETW + L1) needs Administrator and a live machine, so it only runs with
  ``ARGSPOOF_LAB=1``::

      $env:ARGSPOOF_LAB = 1; .\\.venv\\Scripts\\python -m pytest tests/test_lab_true_positive.py -v

Without ``ARGSPOOF_LAB`` those two tests are reported as skipped, so the default suite stays hermetic.
"""
from __future__ import annotations

import ctypes
import os
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone

import pytest

import peb_overwrite

from argspoof.sensors.peb_reader import read_live_command_line

LAB = os.environ.get("ARGSPOOF_LAB") == "1"
PING = r"cmd.exe /c ping -n 2 127.0.0.1"
PING_FAKE = r"cmd.exe /c ping -n 2 192.0.2.1"
PING_PADDED = r"cmd.exe /c ping -n 6 127.0.0.1   "


def _elevated() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # not Windows: the payload tests cannot run at all
        return False


lab_only = pytest.mark.skipif(not LAB, reason="end-to-end lab test: set ARGSPOOF_LAB=1")
needs_admin = pytest.mark.skipif(not _elevated(), reason="ETW kernel sessions need an elevated shell")


@contextmanager
def detector():
    """Real sensors + real pipeline, same wiring as `--selftest`."""
    from argspoof.config import DetectorConfig
    from argspoof.pipeline import DetectionPipeline
    from argspoof.sensors.etw_sensor import EtwSensor

    cfg = DetectorConfig.default()
    alerts, signals = [], []
    pipe = DetectionPipeline(cfg, lambda: datetime.now(timezone.utc), read_live_command_line,
                             alerts.append, (), signals.append, demand_async=False)
    sensor = EtwSensor(pipe, cfg)
    sensor.start()
    stop = threading.Event()

    def ticker():
        while not stop.is_set():
            pipe.tick()
            time.sleep(0.05)

    threading.Thread(target=ticker, name="tick", daemon=True).start()
    try:
        time.sleep(1.0)  # let the sessions deliver the first rundown events
        yield pipe, signals, alerts, sensor.disabled
    finally:
        stop.set()
        sensor.stop()


def _wait(pred, seconds: float = 8.0) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


# ---- the payload, verified on every run ------------------------------------------------------------------------

def test_payload_rewrites_the_child_command_line_before_it_runs():
    pi = peb_overwrite.spoof_and_run(PING, fake=PING_FAKE)
    try:
        time.sleep(0.3)
        live = read_live_command_line(pi.dwProcessId)
    finally:
        peb_overwrite.close(pi)
    assert live.error is None
    assert live.text == PING_FAKE


def test_payload_can_truncate_the_length_without_moving_the_buffer():
    pi = peb_overwrite.spoof_and_run(PING_PADDED, truncate_bytes=4)
    try:
        time.sleep(0.3)
        live = read_live_command_line(pi.dwProcessId)
    finally:
        peb_overwrite.close(pi)
    assert live.error is None
    assert live.length_bytes == 2 * len(PING_PADDED) - 4      # shorter Length than the buffer holds
    assert live.maximum_length_bytes - live.length_bytes > 2  # the L1_LENGTH_TRUNCATED precondition
    assert live.buffer_inside_param_block is True             # buffer untouched: only the field lies


# ---- end to end: does the detector call it? --------------------------------------------------------------------

@lab_only
@needs_admin
def test_overwrite_is_detected_as_l1_mismatch_and_alerts():
    with detector() as (_, signals, alerts, disabled):
        pi = peb_overwrite.spoof_and_run(r"cmd.exe /c ping -n 8 127.0.0.1",
                                        fake=r"cmd.exe /c ping -n 8 192.0.2.1")
        pid = pi.dwProcessId
        try:
            detected = _wait(lambda: any(s.id == "L1_MISMATCH" and s.key.pid == pid for s in signals))
        finally:
            peb_overwrite.close(pi)
    assert detected, [(s.id, s.key.pid, s.detail[:120]) for s in signals]
    assert any(a.key.pid == pid and a.score >= 70 for a in alerts)
    if "audit" not in disabled:
        # the write itself, seen by Kernel-Audit-API-Calls: VM_WRITE on the child before it ran
        assert any(s.id == "L2_REMOTE_WRITE_EARLY" and s.key.pid == pid for s in signals), \
            [(s.id, s.key.pid) for s in signals]


@lab_only
@needs_admin
def test_length_tamper_is_detected_as_truncation():
    with detector() as (_, signals, _, _):
        pi = peb_overwrite.spoof_and_run(r"cmd.exe /c ping -n 8 127.0.0.1   ", truncate_bytes=4)
        pid = pi.dwProcessId
        try:
            detected = _wait(lambda: any(s.id == "L1_LENGTH_TRUNCATED" and s.key.pid == pid for s in signals))
        finally:
            peb_overwrite.close(pi)
    assert detected, [(s.id, s.key.pid, s.detail[:120]) for s in signals]


@lab_only
@needs_admin
def test_edit_after_the_process_started_is_caught_by_a_later_checkpoint():
    """No CREATE_SUSPENDED: the write happens ~1 s after resume, so the resume checkpoint already passed.
    Only the 5 s timer or the randomized re-read can see it."""
    with detector() as (_, signals, _, disabled):
        pi = peb_overwrite.run_then_spoof(r"cmd.exe /c ping -n 12 127.0.0.1",
                                          fake=r"cmd.exe /c ping -n 12 192.0.2.1")
        pid = pi.dwProcessId
        try:
            detected = _wait(lambda: any(s.id == "L1_MISMATCH" and s.key.pid == pid for s in signals),
                             seconds=12.0)
        finally:
            peb_overwrite.terminate(pi)
            peb_overwrite.close(pi)
    assert detected, [(s.id, s.key.pid, s.detail[:120]) for s in signals]
    if "audit" not in disabled:
        # here the write happens after resume, so it is the not-early variant
        assert any(s.id == "L2_REMOTE_WRITE" and s.key.pid == pid for s in signals), \
            [(s.id, s.key.pid) for s in signals]


@lab_only
@needs_admin
def test_suspended_child_is_flagged_when_nobody_resumes_it():
    """The injection shape without the write: CREATE_SUSPENDED held past the window must light up Layer 2."""
    with detector() as (_, signals, _, _):
        pi = peb_overwrite.spawn_suspended(r"cmd.exe /c ping -n 8 127.0.0.1")
        pid = pi.dwProcessId
        try:
            detected = _wait(lambda: any(s.id == "L2_SUSPENDED_START" and s.key.pid == pid for s in signals))
        finally:
            peb_overwrite.terminate(pi)          # never resumed: closing the handles would leave it frozen
            peb_overwrite.close(pi)
    assert detected
