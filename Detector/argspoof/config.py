"""Detector configuration (tunables named after MITRE DET0045/AN0126 mutable elements)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, fields
from typing import Mapping

DEFAULT_WEIGHTS: Mapping[str, int] = {
    "L1_MISMATCH": 70,
    "L1_LENGTH_TRUNCATED": 40,
    "L1_BUFFER_MOVED": 30,
    "L1_UNREADABLE": 0,
    "L1_EMBEDDED_NUL": 10,
    "L1_BASELINE_DISAGREE": 70,
    "L1_RUNDOWN_CHANGED": 40,
    "L2_SUSPENDED_START": 30,
    "L2_REMOTE_WRITE": 40,
    "L2_REMOTE_WRITE_EARLY": 50,
    "L2_WRITE_SENSITIVE_TARGET": 20,
    "L2_PROCESS_TAMPERING": 60,
    "L3_NET_UNEXPECTED": 35,
    "L3_CHILD_SPAWN_UNEXPECTED": 25,
    "L4_BAD_ARGS_FOR_IMAGE": 25,
    "L4_PARENT_CHILD_ANOMALY": 25,
    "L4_IMAGE_MASQUERADE": 40,
}

DEFAULT_SENSITIVE = ("explorer.exe", "lsass.exe", "winlogon.exe", "services.exe", "csrss.exe")


@dataclass(frozen=True)
class KnownRewriter:
    """A benign Windows component that rewrites its own PEB command line after start. A creation/live pair is
    ignored by Layer 1 only when the image matches AND both regexes match (so conhost with other arguments still alerts)."""
    image: str
    creation_regex: str
    live_regex: str


# Observed on a healthy Windows 11 host: `conhost.exe 0xffffffff -ForceV1` becomes `conhost.exe 0x4`.
DEFAULT_REWRITERS = (
    KnownRewriter("conhost.exe",
                  r'^"?[^"\s]*conhost\.exe"?\s+0x[0-9a-fA-F]+(\s+-ForceV\d)?\s*$',
                  r'^"?[^"\s]*conhost\.exe"?\s+0x[0-9a-fA-F]+\s*$'),
)


@dataclass(frozen=True)
class DetectorConfig:
    suspended_process_window_ms: int = 2000
    behavioral_correlation_window_ms: int = 60000
    sensitive_processes: tuple[str, ...] = DEFAULT_SENSITIVE
    alert_threshold: int = 70
    weights: Mapping[str, int] = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    checkpoint_delays_ms: tuple[int, ...] = (500, 5000)
    # Randomized re-read of the live command line of every tracked process. A spoofer that restores the original
    # string just before someone queries the PEB is invisible to the two fixed checkpoints; unpredictable sampling
    # (0.7x-1.3x of this value) is what turns that from a blind spot into a cost. 0 disables it.
    periodic_recheck_ms: int = 120_000
    etw_flush_ms: int = 15
    queue_size: int = 50000
    known_rewriters: tuple[KnownRewriter, ...] = DEFAULT_REWRITERS
    sysmon_enabled: bool = True  # use Sysmon EID 1/25 when its driver is running; degrade quietly otherwise

    def weight(self, signal_id: str) -> int:
        return int(self.weights[signal_id])

    @staticmethod
    def default() -> "DetectorConfig":
        return DetectorConfig()


def _validate(cfg: DetectorConfig) -> DetectorConfig:
    for name in ("suspended_process_window_ms", "behavioral_correlation_window_ms", "etw_flush_ms", "queue_size"):
        if getattr(cfg, name) <= 0:
            raise ValueError(f"{name} must be > 0")
    if cfg.periodic_recheck_ms < 0:
        raise ValueError("periodic_recheck_ms must be >= 0")
    if not 1 <= cfg.alert_threshold <= 100:
        raise ValueError("alert_threshold must be within 1..100")
    if any(d <= 0 for d in cfg.checkpoint_delays_ms):
        raise ValueError("checkpoint_delays_ms entries must be > 0")
    for kr in cfg.known_rewriters:
        for rx in (kr.creation_regex, kr.live_regex):
            try:
                re.compile(rx)
            except re.error as exc:
                raise ValueError(f"invalid regex in known_rewriters[{kr.image}]: {exc}") from exc
    for sid, w in cfg.weights.items():
        if sid not in DEFAULT_WEIGHTS:
            raise ValueError(f"unknown signal id in weights: {sid}")
        if w < 0:
            raise ValueError(f"negative weight for {sid}")
    return cfg


def load_config(path: str) -> DetectorConfig:
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    known = {f.name for f in fields(DetectorConfig)}
    unknown = set(raw) - known
    if unknown:
        raise ValueError(f"unknown config keys: {sorted(unknown)}")
    kwargs = dict(raw)
    if "weights" in kwargs:
        kwargs["weights"] = {**DEFAULT_WEIGHTS, **kwargs["weights"]}
    for tup in ("sensitive_processes", "checkpoint_delays_ms"):
        if tup in kwargs:
            kwargs[tup] = tuple(kwargs[tup])
    if "known_rewriters" in kwargs:
        kwargs["known_rewriters"] = tuple(
            KnownRewriter(k["image"].lower(), k["creation_regex"], k["live_regex"]) for k in kwargs["known_rewriters"])
    return _validate(DetectorConfig(**kwargs))
