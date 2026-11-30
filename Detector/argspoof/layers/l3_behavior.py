"""Layer 3: behaviour that contradicts what the (creation-time) command line says the process is."""
from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass
from datetime import timedelta

from argspoof.config import DetectorConfig
from argspoof.models import BehaviorEvent, BehaviorKind, ProcessKey, Signal
from argspoof.registry import ProcessRegistry


@dataclass(frozen=True)
class BehaviorProfile:
    image_basename: str
    args_regex: str | None
    allowed: frozenset[BehaviorKind]


def load_profiles(path: str) -> list[BehaviorProfile]:
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    return [BehaviorProfile(p["image"].lower(), p.get("args_regex"), frozenset(BehaviorKind[k] for k in p["allowed"]))
            for p in raw["profiles"]]


_SIGNAL_FOR = {BehaviorKind.NETWORK_CONNECT: "L3_NET_UNEXPECTED", BehaviorKind.CHILD_PROCESS: "L3_CHILD_SPAWN_UNEXPECTED"}


class Layer3:
    def __init__(self, registry: ProcessRegistry, cfg: DetectorConfig, profiles: list[BehaviorProfile]):
        self._reg, self._cfg, self._profiles = registry, cfg, profiles
        self._emitted: set[tuple[ProcessKey, str]] = set()
        self._lock = threading.Lock()

    def forget(self, key: ProcessKey) -> None:
        with self._lock:
            self._emitted = {x for x in self._emitted if x[0] != key}

    def on_behavior(self, e: BehaviorEvent) -> list[Signal]:
        sid = _SIGNAL_FOR.get(e.kind)
        rec = self._reg.get_by_pid(e.pid)
        cmd = rec.trusted_command_line if rec is not None else None
        if sid is None or rec is None or cmd is None:
            return []
        if e.at_utc - rec.created_utc > timedelta(milliseconds=self._cfg.behavioral_correlation_window_ms):
            return []
        for p in self._profiles:  # first matching profile decides
            if p.image_basename != rec.image_basename:
                continue
            if p.args_regex is not None and not re.search(p.args_regex, cmd):
                continue
            if e.kind in p.allowed:
                return []
            with self._lock:
                if (rec.key, sid) in self._emitted:
                    return []
                self._emitted.add((rec.key, sid))
            return [Signal(rec.key, sid, self._cfg.weight(sid),
                           f"{rec.image_basename} performed {e.kind.value} ({e.target}) not allowed for "
                           f"command line {cmd[:200]!r}", e.at_utc)]
        return []
