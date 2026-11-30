import json

from argspoof import cli


def test_startup_failure_returns_exit_code_2_and_message(monkeypatch, tmp_path, capsys):
    def boom(*a, **k):
        raise PermissionError("ETW kernel sessions need Administrator rights")
    monkeypatch.setattr(cli, "_start_sensor", boom)
    rc = cli.main(["--out", str(tmp_path / "a.jsonl")])
    assert rc == 2 and "Administrator" in capsys.readouterr().err


def test_kernel_logger_busy_message_is_surfaced(monkeypatch, tmp_path, capsys):
    def busy(*a, **k):
        raise RuntimeError('required ETW session NT Kernel Logger failed to start: [WinError 183] (another tool holds "NT Kernel Logger")')
    monkeypatch.setattr(cli, "_start_sensor", busy)
    assert cli.main(["--dump-events"]) == 2
    assert "NT Kernel Logger" in capsys.readouterr().err


def test_shipped_config_and_profiles_load():
    cfg, profiles = cli._load(cli._parser().parse_args([]))
    assert cfg.alert_threshold == 70 and len(profiles) >= 1
    json.dumps({"ok": True})
