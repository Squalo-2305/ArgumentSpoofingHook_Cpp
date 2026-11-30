"""Layer 4: static anomalies: image/argument combinations and parent-child pairs that a healthy system never shows."""
from __future__ import annotations

import ntpath
import os
import re
from datetime import datetime

from argspoof.config import DetectorConfig
from argspoof.models import ProcessRecord, Signal

# image -> parents a healthy system uses (checked only when the parent record is known)
EXPECTED_PARENT = {
    "svchost.exe": {"services.exe"},
    "lsass.exe": {"wininit.exe"},
    "services.exe": {"wininit.exe"},
    "wininit.exe": {"smss.exe"},
    "winlogon.exe": {"smss.exe"},
    "csrss.exe": {"smss.exe"},
}
SYSTEM_BINARIES = frozenset(EXPECTED_PARENT) | {"smss.exe"}
# Living-off-the-land binaries that attackers rename (or rename other tools to look like): needs Sysmon's
# OriginalFileName (PE version resource) to compare with the name on disk.
LOLBINS = frozenset({"cmd.exe", "powershell.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe",
                     "cscript.exe", "conhost.exe"})
MASQUERADE_WATCHED = SYSTEM_BINARIES | LOLBINS


def _args_after_argv0(cmd: str) -> str:
    cmd = cmd.strip()
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return "" if end == -1 else cmd[end + 1:].strip()
    return cmd.split(None, 1)[1].strip() if len(cmd.split(None, 1)) > 1 else ""


def _system32_dirs() -> tuple[str, ...]:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return (ntpath.normcase(ntpath.join(root, "System32")), ntpath.normcase(ntpath.join(root, "SysWOW64")))


def evaluate(r: ProcessRecord, parent: ProcessRecord | None, cfg: DetectorConfig, now: datetime) -> list[Signal]:
    out: list[Signal] = []
    name, cmd = r.image_basename, r.trusted_command_line or ""

    def sig(sid: str, detail: str) -> None:
        out.append(Signal(r.key, sid, cfg.weight(sid), detail, now))

    orig = (r.original_file_name or "").strip().lower()
    if orig and orig != "-" and orig != name and (name in MASQUERADE_WATCHED or orig in MASQUERADE_WATCHED):
        sig("L4_IMAGE_MASQUERADE", f"file is named {name} but its PE original file name is {orig}")
    if r.trusted_command_line is not None:
        args = _args_after_argv0(cmd)
        if name == "svchost.exe" and not re.search(r"(^|\s)-k(\s|$)", args):
            sig("L4_BAD_ARGS_FOR_IMAGE", "svchost.exe without -k")
        if name == "rundll32.exe" and not args:
            sig("L4_BAD_ARGS_FOR_IMAGE", "rundll32.exe without arguments")
    if (parent is not None and parent.created_utc <= r.created_utc
            and name in EXPECTED_PARENT and parent.image_basename not in EXPECTED_PARENT[name]):
        sig("L4_PARENT_CHILD_ANOMALY", f"{name} started by {parent.image_basename}, expected {sorted(EXPECTED_PARENT[name])}")
    if name in SYSTEM_BINARIES and ntpath.isabs(r.image_path):
        if ntpath.normcase(ntpath.dirname(r.image_path)) not in _system32_dirs():
            sig("L4_BAD_ARGS_FOR_IMAGE", f"{name} runs from {r.image_path}, outside System32")
    return out
