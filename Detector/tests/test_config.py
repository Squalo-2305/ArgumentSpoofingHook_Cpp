import json

import pytest

from argspoof.config import DEFAULT_WEIGHTS, DetectorConfig, load_config


def test_default_matches_documented_values():
    c = DetectorConfig.default()
    assert (c.suspended_process_window_ms, c.behavioral_correlation_window_ms, c.alert_threshold) == (2000, 60000, 70)
    assert "lsass.exe" in c.sensitive_processes
    assert c.weight("L1_MISMATCH") == 70 and c.weight("L1_UNREADABLE") == 0


def test_shipped_detector_json_is_valid_and_equals_defaults():
    from pathlib import Path
    c = load_config(str(Path(__file__).resolve().parent.parent / "detector.json"))
    assert dict(c.weights) == dict(DEFAULT_WEIGHTS)


def _write(tmp_path, data):
    p = tmp_path / "c.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    return str(p)


def test_shipped_json_rewriters_equal_defaults():
    from pathlib import Path
    from argspoof.config import DEFAULT_REWRITERS
    c = load_config(str(Path(__file__).resolve().parent.parent / "detector.json"))
    assert c.known_rewriters == DEFAULT_REWRITERS


def test_invalid_rewriter_regex_rejected(tmp_path):
    with pytest.raises(ValueError):
        load_config(_write(tmp_path, {"known_rewriters": [{"image": "a.exe", "creation_regex": "(", "live_regex": "x"}]}))


def test_weights_override_is_merged_onto_defaults(tmp_path):
    c = load_config(_write(tmp_path, {"weights": {"L2_SUSPENDED_START": 55}}))
    assert c.weight("L2_SUSPENDED_START") == 55 and c.weight("L1_MISMATCH") == 70


@pytest.mark.parametrize("bad", [
    {"suspended_process_window_ms": 0},
    {"behavioral_correlation_window_ms": -5},
    {"alert_threshold": 0},
    {"alert_threshold": 101},
    {"checkpoint_delays_ms": [0]},
    {"periodic_recheck_ms": -1},
    {"weights": {"NOT_A_SIGNAL": 5}},
    {"weights": {"L1_MISMATCH": -1}},
    {"unknown_key": 1},
])
def test_invalid_config_rejected(tmp_path, bad):
    with pytest.raises(ValueError):
        load_config(_write(tmp_path, bad))
