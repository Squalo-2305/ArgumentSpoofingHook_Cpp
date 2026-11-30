"""Command line entry point: `python -m argspoof [--selftest | --dump-events | run]` (elevated shell)."""
from __future__ import annotations

import argparse
import json
import logging
import statistics
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from argspoof import __version__
from argspoof.config import DetectorConfig, load_config
from argspoof.layers.l1_checkpoint import normalize
from argspoof.layers.l3_behavior import load_profiles
from argspoof.pipeline import DetectionPipeline

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = ROOT / "detector.json"
DEFAULT_PROFILES = Path(__file__).resolve().parent / "profiles.json"


def _clock() -> datetime:
    return datetime.now(timezone.utc)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="argspoof", description="Process argument spoofing detector (T1564.010). Run elevated.")
    p.add_argument("--config", default=str(DEFAULT_CONFIG), help="detector.json (default: next to the package)")
    p.add_argument("--profiles", default=str(DEFAULT_PROFILES), help="Layer 3 behaviour profiles JSON")
    p.add_argument("--out", default="alerts.jsonl", help="alerts file, one JSON object per line (append)")
    p.add_argument("--signals-out", default=None, help="also log every individual signal to this JSONL file")
    p.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = until Ctrl+C)")
    p.add_argument("--status-interval", type=float, default=60, help="seconds between status lines (0 = off)")
    p.add_argument("--dump-events", action="store_true", help="print sensor events instead of detecting (diagnostics)")
    p.add_argument("--selftest", action="store_true",
                   help="negative-control end-to-end check: spawn benign processes, verify baselines/checkpoints, measure latency")
    p.add_argument("--force-stop-kernel-logger", action="store_true",
                   help='stop an existing "NT Kernel Logger" session before starting')
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=f"argspoof {__version__}")
    return p


def _load(args) -> tuple[DetectorConfig, list]:
    cfg = load_config(args.config) if Path(args.config).exists() else DetectorConfig.default()
    profiles = load_profiles(args.profiles) if Path(args.profiles).exists() else []
    return cfg, profiles


def _start_sensor(sink, cfg, force):
    from argspoof.sensors.etw_sensor import EtwSensor
    sensor = EtwSensor(sink, cfg, force_stop_kernel_logger=force)
    sensor.start()
    return sensor


class _DumpSink:
    def on_process_started(self, r):
        print(f"[{r.baseline_source:8}] START pid={r.key.pid} ppid={r.parent_pid} image={r.image_path} cmd={r.creation_command_line!r}")

    def on_process_stopped(self, pid, at):
        print(f"[stop    ] END   pid={pid}")

    def on_process_image(self, pid, path, at):
        print(f"[image   ] pid={pid} path={path}")

    def on_image_loaded(self, e):
        print(f"[load    ] pid={e.pid} {e.image_path}")

    def on_open_process(self, e):
        print(f"[open    ] src={e.source_pid} -> target={e.target_pid} access=0x{e.desired_access:x}")

    def on_sysmon_create(self, e):
        print(f"[sysmon1 ] pid={e.pid} image={e.image} orig={e.original_file_name} user={e.user} cmd={e.command_line!r}")

    def on_sysmon_tamper(self, e):
        print(f"[sysmon25] pid={e.pid} {e.kind} {e.image}")

    def on_behavior(self, e):
        print(f"[behavior] pid={e.pid} {e.kind.value} {e.target}")


def _run_loop(pipeline: DetectionPipeline, sensor, duration: float, status_interval: float) -> None:
    t0 = last = time.time()
    try:
        while duration <= 0 or time.time() - t0 < duration:
            pipeline.tick()
            time.sleep(0.1)
            if status_interval and time.time() - last >= status_interval:
                last = time.time()
                print(f"[status] events={sensor.events_seen} dropped={sensor.dropped} errors={sensor.errors} "
                      f"alerts={pipeline.stats['alerts']} tracked={len(pipeline.registry)}", flush=True)
    except KeyboardInterrupt:
        print("\nstopping...")


def run(args) -> int:
    cfg, profiles = _load(args)
    out = open(args.out, "a", encoding="utf-8")
    sig_out = open(args.signals_out, "a", encoding="utf-8") if args.signals_out else None
    lock = threading.Lock()

    out_path = Path(args.out).resolve()
    written = [0]

    def sink(alert) -> None:
        line = json.dumps(alert.to_dict(), ensure_ascii=False)
        with lock:
            out.write(line + "\n")
            out.flush()
            written[0] += 1
            n = written[0]
        info = alert.info
        detail = "".join(f"\n        - {s.id} (+{s.weight}): {s.detail[:200]}" for s in alert.signals if s.weight > 0)
        print(f"\n[ALERT #{n}] score={alert.score} pid={alert.key.pid} image={info.get('image')}{detail}"
              f"\n        full record -> {out_path}  (alert #{n} of this run; one JSON object per line)", flush=True)

    def signal_sink(s) -> None:
        if args.verbose:
            print(f"[signal] pid={s.key.pid} {s.id} w={s.weight} {s.detail}", flush=True)
        if sig_out:
            with lock:
                sig_out.write(json.dumps({"pid": s.key.pid, **s.to_dict()}, ensure_ascii=False) + "\n")
                sig_out.flush()

    from argspoof.sensors.peb_reader import read_live_command_line
    pipeline = DetectionPipeline(cfg, _clock, read_live_command_line, sink, profiles, signal_sink, sink_async=True)
    try:
        sensor = _start_sensor(pipeline, cfg, args.force_stop_kernel_logger)
    except (PermissionError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if sensor.disabled:
        print(f"WARNING: degraded layers (optional sessions unavailable): {sensor.disabled}", file=sys.stderr)
    print(f"argspoof {__version__} running (threshold={cfg.alert_threshold}). Alerts print here and are appended to "
          f"{out_path}. Ctrl+C to stop.", flush=True)
    try:
        _run_loop(pipeline, sensor, args.duration, args.status_interval)
    finally:
        sensor.stop()
        pipeline.close()  # flush queued alerts/signals before the files are closed
        out.close()
        if sig_out:
            sig_out.close()
    print(f"done: events={sensor.events_seen} dropped={sensor.dropped} errors={sensor.errors} alerts={pipeline.stats['alerts']}")
    return 0


def dump_events(args) -> int:
    cfg, _ = _load(args)
    try:
        sensor = _start_sensor(_DumpSink(), cfg, args.force_stop_kernel_logger)
    except (PermissionError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print("dumping events (Ctrl+C to stop)...", flush=True)
    t0 = time.time()
    try:
        while args.duration <= 0 or time.time() - t0 < args.duration:
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        sensor.stop()
    return 0


class _LagSink:
    """Forwards to the pipeline and records how late each creation event reaches us."""

    def __init__(self, pipeline):
        self._p = pipeline
        self.lag_ms: list[float] = []

    def on_process_started(self, r):
        if r.baseline_source == "creation":
            self.lag_ms.append((_clock() - r.created_utc).total_seconds() * 1000)
        self._p.on_process_started(r)

    def __getattr__(self, name):
        return getattr(self._p, name)


def selftest(args) -> int:
    import subprocess
    cfg, profiles = _load(args)
    alerts: list = []
    signals: list = []
    from argspoof.sensors.peb_reader import read_live_command_line
    pipeline = DetectionPipeline(cfg, _clock, read_live_command_line, alerts.append, profiles, signals.append)
    lag = _LagSink(pipeline)
    try:
        sensor = _start_sensor(lag, cfg, args.force_stop_kernel_logger)
    except (PermissionError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    stop = threading.Event()

    def ticker():
        while not stop.is_set():
            pipeline.tick()
            time.sleep(0.05)

    threading.Thread(target=ticker, daemon=True).start()
    results: list[tuple[str, bool, str]] = []
    try:
        time.sleep(1.0)
        long_cmd = ["ping", "-n", "4", "127.0.0.1"]
        long_p = subprocess.Popen(long_cmd, stdout=subprocess.DEVNULL)
        time.sleep(1.5)
        rec = pipeline.registry.get_by_pid(long_p.pid)
        want = normalize(subprocess.list2cmdline(long_cmd))
        got = normalize(rec.creation_command_line or "") if rec else ""
        results.append(("baseline captured from NT Kernel Logger", rec is not None and got == want,
                        f"expected {want!r}, got {got!r}"))
        use_sysmon = cfg.sysmon_enabled and "sysmon" not in sensor.disabled
        if use_sysmon:
            sgot = normalize(rec.sysmon_command_line or "") if rec else ""
            results.append(("second baseline captured from Sysmon EID 1", sgot == want,
                            f"expected {want!r}, got {sgot!r}, original_file_name={rec.original_file_name if rec else None}"))
        # Benign suspended child (documented CREATE_SUSPENDED flag, as debuggers use). Nothing is written to it;
        # it is only held past the suspended window so Layer 2's primary signal can be observed.
        susp = subprocess.Popen(["ping", "-n", "2", "127.0.0.1"], creationflags=0x4, stdout=subprocess.DEVNULL)
        for _ in range(20):  # very short-lived: usually gone before ETW delivers (documented limitation)
            subprocess.run(["cmd", "/c", "exit", "0"])
        batch = [subprocess.Popen(["ping", "-n", "2", "127.0.0.1"], stdout=subprocess.DEVNULL) for _ in range(12)]
        for p in batch:  # ~1 s lifetime: enough for resume checkpoints and latency statistics
            p.wait()
        long_p.wait()
        time.sleep(6.0)  # let the 5 s timer checkpoint fire on a (formerly) long-lived pid and the stragglers finish
        susp_flagged = any(s.id == "L2_SUSPENDED_START" and s.key.pid == susp.pid for s in signals)
        susp.kill()
        susp.wait()
    finally:
        stop.set()
        sensor.stop()
    st = pipeline.stats
    res_lat = pipeline.latencies_ms["resume"]
    results += [
        ("layer 2 flags a benign suspended process", susp_flagged, "L2_SUSPENDED_START for the CREATE_SUSPENDED child"),
        ("resume checkpoints executed", st["checkpoint_resume"] >= 1, f"count={st['checkpoint_resume']}"),
        ("timer checkpoints executed", st["checkpoint_timer"] >= 1, f"count={st['checkpoint_timer']}"),
        ("no false L1_MISMATCH on benign processes", st["signal_L1_MISMATCH"] == 0, f"count={st['signal_L1_MISMATCH']}"),
        ("no alerts on benign activity", not alerts, f"alerts={[a.to_dict()['signals'] for a in alerts][:2]}"),
        *([("both baselines agree on every benign process (no L1_BASELINE_DISAGREE)",
            st["signal_L1_BASELINE_DISAGREE"] == 0 and st["sysmon_applied"] >= 1,
            f"sysmon_applied={st['sysmon_applied']} disagree={st['signal_L1_BASELINE_DISAGREE']}"),
           ("no benign process flagged as masquerading", st["signal_L4_IMAGE_MASQUERADE"] == 0,
            f"count={st['signal_L4_IMAGE_MASQUERADE']}")] if use_sysmon else []),
        ("no events dropped", sensor.dropped == 0, f"dropped={sensor.dropped}"),
        ("no sensor dispatch errors", sensor.errors == 0, f"errors={sensor.errors}"),
    ]
    print(f"\nargspoof selftest ({len(lag.lag_ms)} creation events seen; degraded layers: {sensor.disabled or 'none'})")
    for name, ok, detail in results:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
    if lag.lag_ms:
        s = sorted(lag.lag_ms)
        print(f"  creation-event delivery lag ms: median={statistics.median(s):.0f} p95={s[int(len(s) * 0.95) - 1]:.0f} max={s[-1]:.0f}")
    if res_lat:
        s = sorted(res_lat)
        print(f"  resume-checkpoint live-read ms: median={statistics.median(s):.1f} p95={s[max(0, int(len(s) * 0.95) - 1)]:.1f} (n={len(s)})")
    print(f"  stats: {dict(st)}")
    return 0 if all(ok for _, ok, _ in results) else 1


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    # pywintrace complains about TDH fields it cannot decode on events we never use (services, drivers): those
    # warnings say nothing about the detector, so they are off even with -v.
    logging.getLogger("etw.etw").setLevel(logging.ERROR)
    if args.selftest:
        return selftest(args)
    if args.dump_events:
        return dump_events(args)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
