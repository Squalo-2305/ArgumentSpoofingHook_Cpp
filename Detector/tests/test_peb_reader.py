import ctypes
import os
import subprocess
import sys

import pytest

from argspoof.layers.l1_checkpoint import normalize

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")

from argspoof.sensors.peb_reader import read_live_command_line  # noqa: E402


def own_command_line() -> str:
    ctypes.windll.kernel32.GetCommandLineW.restype = ctypes.c_wchar_p
    return ctypes.windll.kernel32.GetCommandLineW()


def test_reads_own_process_text_and_raw_fields():
    live = read_live_command_line(os.getpid())
    assert live.error is None
    assert normalize(live.text) == normalize(own_command_line())
    assert live.length_bytes == 2 * len(live.text)           # untouched command line: no truncation
    assert live.maximum_length_bytes >= live.length_bytes
    assert live.buffer_inside_param_block is True


def test_reads_child_process():
    child = subprocess.Popen(["ping", "-n", "4", "127.0.0.1"], stdout=subprocess.DEVNULL)
    try:
        live = read_live_command_line(child.pid)
        assert live.error is None and normalize(live.text) == "ping -n 4 127.0.0.1"
    finally:
        child.kill()
        child.wait()


def test_exited_pid_reports_error_instead_of_raising():
    child = subprocess.Popen(["cmd", "/c", "exit", "0"])
    child.wait()
    live = read_live_command_line(child.pid)
    assert live.text is None and live.error is not None


def test_protected_process_does_not_raise():
    out = subprocess.run(["tasklist", "/fi", "imagename eq csrss.exe", "/fo", "csv", "/nh"], capture_output=True, text=True).stdout
    pid = int(out.splitlines()[0].split('","')[1])
    live = read_live_command_line(pid)
    assert live.error is None or live.error.startswith(("open-failed", "ntstatus"))


def test_nonexistent_pid_reports_error():
    assert read_live_command_line(0x7FFFFFF0).error is not None
