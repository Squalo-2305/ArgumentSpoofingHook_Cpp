from argspoof.config import DetectorConfig
from argspoof.layers.l1_checkpoint import LiveCommandLine, baseline_disagree, compare, normalize
from helpers import T0, make_record

CFG = DetectorConfig.default()


def ids(signals):
    return [s.id for s in signals]


def test_equal_after_normalization_no_signal():
    base = make_record(cmd='"C:\\Windows\\System32\\cmd.exe"  /c  dir')
    live = LiveCommandLine("C:\\Windows\\System32\\CMD.EXE /c dir")
    assert compare(base, live, T0, CFG) == []


def test_argument_case_difference_is_a_mismatch():
    assert ids(compare(make_record(cmd="tool.exe -Key A"), LiveCommandLine("tool.exe -key A"), T0, CFG)) == ["L1_MISMATCH"]


def test_quoted_argument_whitespace_is_preserved():
    assert normalize('a.exe "x   y"') != normalize('a.exe "x y"')


def test_different_arguments_emit_mismatch_with_both_strings_in_detail():
    s = compare(make_record(cmd="powershell.exe -nop"), LiveCommandLine("powershell.exe -enc AAAA"), T0, CFG)
    assert ids(s) == ["L1_MISMATCH"] and s[0].weight == 70
    assert "-nop" in s[0].detail and "-enc AAAA" in s[0].detail


def test_truncated_length_emits_truncated():
    base = make_record(cmd="svchost.exe -k netsvcs")
    live = LiveCommandLine("svchost.exe -k netsvcs", length_bytes=2 * len("svchost.exe"), maximum_length_bytes=2 * 60 + 2)
    assert ids(compare(base, live, T0, CFG)) == ["L1_LENGTH_TRUNCATED"]


def test_normal_length_with_nul_room_is_not_truncation():
    text = "cmd /c dir"
    live = LiveCommandLine(text, length_bytes=2 * len(text), maximum_length_bytes=2 * len(text) + 2, buffer_inside_param_block=True)
    assert compare(make_record(cmd=text), live, T0, CFG) == []


def test_moved_buffer_emits_buffer_moved():
    live = LiveCommandLine("notepad.exe", buffer_inside_param_block=False)
    assert ids(compare(make_record(), live, T0, CFG)) == ["L1_BUFFER_MOVED"]


def test_unreadable_emits_zero_weight_only():
    s = compare(make_record(), LiveCommandLine(None, error="open-failed-5"), T0, CFG)
    assert ids(s) == ["L1_UNREADABLE"] and s[0].weight == 0


def test_rundown_baseline_is_skipped():
    assert compare(make_record(src="rundown"), LiveCommandLine("something else"), T0, CFG) == []


def test_missing_baseline_text_is_skipped():
    assert compare(make_record(cmd=None), LiveCommandLine("x"), T0, CFG) == []


def test_nul_replacing_a_space_is_low_weight_not_a_mismatch():
    # real capture: wmiprvse.exe -Embedding (benign Windows component rewriting its own PEB command line)
    base = make_record(cmd=r"C:\WINDOWS\system32\wbem\wmiprvse.exe -Embedding")
    s = compare(base, LiveCommandLine("C:\\WINDOWS\\system32\\wbem\\wmiprvse.exe\x00-Embedding"), T0, CFG)
    assert ids(s) == ["L1_EMBEDDED_NUL"] and s[0].weight == 10


def test_nul_hiding_different_arguments_is_still_a_mismatch():
    s = compare(make_record(cmd="a.exe -nop"), LiveCommandLine("a.exe\x00-enc AAAA"), T0, CFG)
    assert ids(s) == ["L1_MISMATCH"]


def sysmon_record(kl="notepad.exe -nop", sy="notepad.exe -nop", **kw):
    from dataclasses import replace
    return replace(make_record(cmd=kl, **kw), sysmon_command_line=sy)


def test_baseline_disagreement_between_two_kernel_sources_is_flagged():
    s = baseline_disagree(sysmon_record(kl="notepad.exe -enc AAAA", sy="notepad.exe -nop"), T0, CFG)
    assert ids(s) == ["L1_BASELINE_DISAGREE"] and s[0].weight == 70
    assert "-enc AAAA" in s[0].detail and "-nop" in s[0].detail


def test_baseline_agreement_after_normalization_is_silent():
    assert baseline_disagree(sysmon_record(kl='"C:\\x\\a.exe"  -k', sy="C:\\x\\A.EXE -k"), T0, CFG) == []


def test_baseline_disagree_needs_both_sources_and_a_creation_baseline():
    assert baseline_disagree(make_record(cmd="a"), T0, CFG) == []
    assert baseline_disagree(sysmon_record(kl="a", sy="b", src="rundown"), T0, CFG) == []


def test_live_is_compared_with_the_sysmon_baseline_when_present():
    rec = sysmon_record(kl="notepad.exe -enc AAAA", sy="notepad.exe -nop")   # kernel logger value was read late
    assert ids(compare(rec, LiveCommandLine("notepad.exe -enc AAAA"), T0, CFG)) == ["L1_MISMATCH"]
    assert compare(rec, LiveCommandLine("notepad.exe -nop"), T0, CFG) == []


def test_known_benign_rewrite_conhost_is_ignored():
    # real capture on a healthy host
    base = make_record(image="conhost.exe", cmd=r"\??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1")
    live = LiveCommandLine(r"\??\C:\WINDOWS\system32\conhost.exe 0x4")
    assert compare(base, live, T0, CFG) == []


def test_conhost_with_other_arguments_still_alerts():
    base = make_record(image="conhost.exe", cmd=r"\??\C:\WINDOWS\system32\conhost.exe 0xffffffff -ForceV1")
    live = LiveCommandLine(r"\??\C:\WINDOWS\system32\conhost.exe 0x4 -enc AAAA")
    assert ids(compare(base, live, T0, CFG)) == ["L1_MISMATCH"]


def test_rewriter_needs_matching_image():
    base = make_record(image="evil.exe", cmd=r"x.exe 0xffffffff -ForceV1")
    assert ids(compare(base, LiveCommandLine("x.exe 0x4"), T0, CFG)) == ["L1_MISMATCH"]


def test_weights_come_from_config():
    from dataclasses import replace
    cfg = replace(CFG, weights={**CFG.weights, "L1_MISMATCH": 55})
    assert compare(make_record(cmd="a"), LiveCommandLine("b"), T0, cfg)[0].weight == 55
