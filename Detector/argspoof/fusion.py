"""Score fusion: sum of distinct signal weights per process inside the correlation window."""
from __future__ import annotations

import threading
from datetime import datetime, timedelta
from typing import Callable

from argspoof.config import DetectorConfig
from argspoof.models import Alert, ProcessKey, Signal


class FusionEngine:
    def __init__(self, cfg: DetectorConfig, clock: Callable[[], datetime]):
        self._cfg, self._clock = cfg, clock
        self._signals: dict[ProcessKey, dict[str, Signal]] = {}
        self._alerted_score: dict[ProcessKey, int] = {}
        self._lock = threading.Lock()

    def _purge(self, key: ProcessKey) -> dict[str, Signal]:
        horizon = self._clock() - timedelta(milliseconds=self._cfg.behavioral_correlation_window_ms)
        sigs = self._signals.setdefault(key, {})
        for sid in [i for i, s in sigs.items() if s.at_utc < horizon]:
            del sigs[sid]
        return sigs

    def has(self, key: ProcessKey, signal_id: str) -> bool:
        with self._lock:
            return signal_id in self._purge(key)

    def add(self, s: Signal) -> Alert | None:
        """Returns an Alert when the score first reaches the threshold, or again when a new distinct id raises it."""
        with self._lock:
            sigs = self._purge(s.key)
            if s.id in sigs:
                return None
            sigs[s.id] = s
            score = min(100, sum(x.weight for x in sigs.values()))
            if s.weight <= 0 or score < self._cfg.alert_threshold:
                return None
            if score <= self._alerted_score.get(s.key, 0):
                return None
            self._alerted_score[s.key] = score
            return Alert(s.key, score, tuple(sorted(sigs.values(), key=lambda x: x.at_utc)), self._clock())

    def forget(self, key: ProcessKey) -> None:
        with self._lock:
            self._signals.pop(key, None)
            self._alerted_score.pop(key, None)
