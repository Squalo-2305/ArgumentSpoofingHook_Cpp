"""Plain data types shared by every layer. No Win32, no ETW."""
from __future__ import annotations

import enum
import ntpath
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, Mapping


@dataclass(frozen=True)
class ProcessKey:
    """pids are reused, so identity is (pid, start time)."""
    pid: int
    start_time_utc: datetime

    def __str__(self) -> str:
        return f"{self.pid}@{self.start_time_utc.isoformat()}"


@dataclass(frozen=True)
class ProcessRecord:
    key: ProcessKey
    parent_pid: int
    image_path: str  # basename from the kernel logger, replaced by the full DOS path when known
    creation_command_line: str | None
    created_utc: datetime
    # "creation": captured by the kernel when the process was created (trusted baseline).
    # "rundown":  process already existed when the detector started; its command line may already be spoofed.
    baseline_source: Literal["creation", "rundown"]
    # Filled in when Sysmon is available (EID 1, captured by an independent kernel callback):
    sysmon_command_line: str | None = None
    sysmon_guid: str | None = None
    original_file_name: str | None = None
    user: str | None = None
    integrity: str | None = None
    hashes: str | None = None
    parent_command_line: str | None = None
    # Rundown processes only: the live command line read shortly after the detector started. Untrusted (it may
    # already be spoofed) but a change afterwards proves a post-start edit.
    rundown_snapshot: str | None = None

    @property
    def image_basename(self) -> str:
        return ntpath.basename(self.image_path).lower()

    @property
    def trusted_command_line(self) -> str | None:
        """The Sysmon (kernel callback) value when we have it, otherwise the NT Kernel Logger one."""
        return self.sysmon_command_line if self.sysmon_command_line is not None else self.creation_command_line


@dataclass(frozen=True)
class Signal:
    key: ProcessKey
    id: str
    weight: int
    detail: str
    at_utc: datetime

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "weight": self.weight, "detail": self.detail, "at_utc": self.at_utc.isoformat()}


@dataclass(frozen=True)
class Alert:
    key: ProcessKey
    score: int
    signals: tuple[Signal, ...]
    at_utc: datetime
    info: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "at_utc": self.at_utc.isoformat(),
            "pid": self.key.pid,
            "process_start_utc": self.key.start_time_utc.isoformat(),
            "score": self.score,
            "signals": [s.to_dict() for s in self.signals],
            "process": dict(self.info),
        }


@dataclass(frozen=True)
class ImageLoadEvent:
    pid: int
    image_path: str
    at_utc: datetime


@dataclass(frozen=True)
class OpenProcessEvent:
    source_pid: int
    target_pid: int
    desired_access: int
    at_utc: datetime


@dataclass(frozen=True)
class SysmonCreateEvent:
    """Sysmon EID 1 (ProcessCreate)."""
    pid: int
    guid: str
    image: str
    command_line: str
    parent_pid: int
    parent_command_line: str | None
    original_file_name: str | None
    user: str | None
    integrity: str | None
    hashes: str | None
    at_utc: datetime


@dataclass(frozen=True)
class SysmonTamperEvent:
    """Sysmon EID 25 (ProcessTampering)."""
    pid: int
    guid: str
    image: str
    kind: str  # e.g. "Image is replaced" / "Image is locked for access"
    at_utc: datetime


class BehaviorKind(enum.Enum):
    NETWORK_CONNECT = "NETWORK_CONNECT"
    CHILD_PROCESS = "CHILD_PROCESS"
    FILE_WRITE = "FILE_WRITE"
    REGISTRY_WRITE = "REGISTRY_WRITE"


@dataclass(frozen=True)
class BehaviorEvent:
    pid: int
    kind: BehaviorKind
    target: str | None
    at_utc: datetime
