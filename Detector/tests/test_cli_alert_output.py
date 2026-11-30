"""run() must print each alert to the console AND say where the JSON file is."""
import json
import threading

from argspoof import cli
from argspoof.config import DetectorConfig
from argspoof.layers.l1_checkpoint import LiveCommandLine
from argspoof.models import ImageLoadEvent
from argspoof.pipeline import DetectionPipeline
from helpers import at, make_record


class FakeSensor:
    disabled, events_seen, dropped, errors = [], 0, 0, 0

    def stop(self):
        pass


def test_alert_is_printed_with_the_json_path_and_written_to_the_file(monkeypatch, tmp_path, capsys):
    def fake_start(sink, cfg, force):
        # drive the real pipeline with a mismatching live read, as the ETW sensor would
        sink.live_reader = lambda pid: LiveCommandLine("powershell.exe -enc AAAA")
        sink.on_process_started(make_record(pid=4242, image="powershell.exe", cmd="powershell.exe -nop"))
        for n in ("powershell.exe", "ntdll.dll", "kernel32.dll"):
            sink.on_image_loaded(ImageLoadEvent(4242, "C:\\Windows\\System32\\" + n, at(5)))
        return FakeSensor()

    monkeypatch.setattr(cli, "_start_sensor", fake_start)
    out = tmp_path / "alerts.jsonl"
    assert cli.main(["--out", str(out), "--duration", "0.2", "--status-interval", "0"]) == 0
    text = capsys.readouterr().out
    assert "[ALERT #1] score=70 pid=4242 image=powershell.exe" in text
    assert "L1_MISMATCH (+70)" in text and "-enc AAAA" in text
    assert str(out.resolve()) in text                      # tells the user which file to open
    rec = json.loads(out.read_text(encoding="utf-8").splitlines()[0])
    assert rec["pid"] == 4242 and rec["score"] == 70
