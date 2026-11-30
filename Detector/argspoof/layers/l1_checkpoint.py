"""Layer 1: multi-checkpoint comparison of the creation-time command line against the live PEB value (D3FEND D3-PSA)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from argspoof.config import DetectorConfig
from argspoof.models import ProcessRecord, Signal


@dataclass(frozen=True)
class LiveCommandLine:
    text: str | None
    length_bytes: int | None = None           # RTL_USER_PROCESS_PARAMETERS.CommandLine.Length
    maximum_length_bytes: int | None = None   # ...CommandLine.MaximumLength
    buffer_inside_param_block: bool | None = None  # CommandLine.Buffer lies inside the ProcessParameters block
    error: str | None = None


def _collapse(s: str) -> str:
    out, in_quote, prev_space = [], False, False
    for ch in s:
        if ch == '"':
            in_quote = not in_quote
        if ch.isspace() and not in_quote:
            if not prev_space:
                out.append(" ")
            prev_space = True
        else:
            out.append(ch)
            prev_space = False
    return "".join(out).strip()


def normalize(s: str) -> str:
    """Trim, drop quotes around argv0 and case-fold it, collapse whitespace outside quotes in the arguments.
    Arguments stay case-sensitive: a case change in the arguments is a real difference."""
    s = s.strip()
    if not s:
        return ""
    if s[0] == '"':
        end = s.find('"', 1)
        argv0, rest = (s[1:], "") if end == -1 else (s[1:end], s[end + 1:])
    else:
        m = re.match(r"\S+", s)
        argv0, rest = m.group(0), s[m.end():]
    return (argv0.casefold() + " " + _collapse(rest)).strip()


def _clip(s: str | None, n: int = 300) -> str:
    s = s or ""
    return s if len(s) <= n else s[:n] + "..."


def _is_known_rewrite(baseline: ProcessRecord, live_text: str, cfg: DetectorConfig) -> bool:
    return any(kr.image == baseline.image_basename
               and re.search(kr.creation_regex, baseline.trusted_command_line or "")
               and re.search(kr.live_regex, live_text)
               for kr in cfg.known_rewriters)


def baseline_disagree(rec: ProcessRecord, now: datetime, cfg: DetectorConfig) -> list[Signal]:
    """Cross-check of the two independent creation-time sources (NT Kernel Logger vs Sysmon EID 1).
    If either was read after a tampering edit the strings differ, which exposes spoofing even when the process has
    already exited and there is no live PEB left to read."""
    if (rec.baseline_source != "creation" or rec.creation_command_line is None or rec.sysmon_command_line is None):
        return []
    if normalize(rec.creation_command_line.replace("\x00", " ")) == normalize(rec.sysmon_command_line.replace("\x00", " ")):
        return []
    return [Signal(rec.key, "L1_BASELINE_DISAGREE", cfg.weight("L1_BASELINE_DISAGREE"),
                   f"kernel-logger={_clip(rec.creation_command_line)!r} sysmon={_clip(rec.sysmon_command_line)!r}", now)]


def rundown_changed(rec: ProcessRecord, snapshot: str, live: LiveCommandLine, now: datetime,
                    cfg: DetectorConfig) -> list[Signal]:
    """A process that already existed when the detector started has no creation-time baseline (its command line may
    be spoofed already, so comparing against it proves nothing). But a *change* between two reads does: the only
    thing that edits that string after start is argument spoofing or a known rewriter."""
    if live.error is not None or live.text is None:
        return []
    if normalize(live.text.replace("\x00", " ")) == normalize(snapshot.replace("\x00", " ")):
        return []
    if _is_known_rewrite(rec, live.text, cfg):
        return []
    return [Signal(rec.key, "L1_RUNDOWN_CHANGED", cfg.weight("L1_RUNDOWN_CHANGED"),
                   f"rundown snapshot={_clip(snapshot)!r} live={_clip(live.text)!r}", now)]


def compare(baseline: ProcessRecord, live: LiveCommandLine, now: datetime, cfg: DetectorConfig) -> list[Signal]:
    if baseline.baseline_source != "creation" or baseline.trusted_command_line is None:
        return []  # no trustworthy baseline: nothing to compare against
    key = baseline.key
    if live.error is not None:
        return [Signal(key, "L1_UNREADABLE", cfg.weight("L1_UNREADABLE"), live.error, now)]
    out: list[Signal] = []
    base = baseline.trusted_command_line
    if live.text is not None:
        # Observed on a healthy host: wmiprvse.exe turns the space before "-Embedding" into a NUL after start.
        # A NUL-for-space edit alone is reported at low weight instead of as a mismatch.
        nul_as_space = live.text.replace("\x00", " ")
        if normalize(nul_as_space) != normalize(base):
            if _is_known_rewrite(baseline, live.text, cfg):
                return out
            out.append(Signal(key, "L1_MISMATCH", cfg.weight("L1_MISMATCH"),
                              f"creation={_clip(base)!r} live={_clip(live.text)!r}", now))
        elif "\x00" in live.text and "\x00" not in base:
            out.append(Signal(key, "L1_EMBEDDED_NUL", cfg.weight("L1_EMBEDDED_NUL"),
                              f"live command line has NUL where the creation one has none: {_clip(live.text)!r}", now))
    if (live.length_bytes is not None and live.maximum_length_bytes is not None
            and live.length_bytes < 2 * len(base) and live.maximum_length_bytes - live.length_bytes > 2):
        out.append(Signal(key, "L1_LENGTH_TRUNCATED", cfg.weight("L1_LENGTH_TRUNCATED"),
                          f"Length={live.length_bytes} MaximumLength={live.maximum_length_bytes} "
                          f"expected>={2 * len(base)}", now))
    if live.buffer_inside_param_block is False:
        out.append(Signal(key, "L1_BUFFER_MOVED", cfg.weight("L1_BUFFER_MOVED"),
                          "CommandLine.Buffer points outside the ProcessParameters block", now))
    return out
