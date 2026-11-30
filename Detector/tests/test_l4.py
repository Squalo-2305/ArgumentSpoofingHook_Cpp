import pytest

from argspoof.config import DetectorConfig
from argspoof.layers.l4_static import evaluate
from helpers import T0, at, make_record

CFG = DetectorConfig.default()


@pytest.fixture(autouse=True)
def _systemroot(monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")


def ids(r, parent=None):
    return [s.id for s in evaluate(r, parent, CFG, T0)]


SERVICES = make_record(pid=10, image="services.exe", cmd="services.exe", created=at(-1000))


def test_svchost_without_k_flagged():
    assert ids(make_record(image="svchost.exe", cmd=r"C:\Windows\system32\svchost.exe"), SERVICES) == ["L4_BAD_ARGS_FOR_IMAGE"]


def test_healthy_svchost_clean():
    r = make_record(image=r"C:\Windows\System32\svchost.exe", cmd=r"C:\Windows\system32\svchost.exe -k netsvcs -p -s Foo")
    assert ids(r, SERVICES) == []


def test_svchost_with_wrong_parent_flagged():
    r = make_record(image="svchost.exe", cmd="svchost.exe -k netsvcs")
    explorer = make_record(pid=10, image="explorer.exe", created=at(-1000))
    assert ids(r, explorer) == ["L4_PARENT_CHILD_ANOMALY"]


def test_rundll32_without_arguments_flagged():
    assert ids(make_record(image="rundll32.exe", cmd="rundll32.exe")) == ["L4_BAD_ARGS_FOR_IMAGE"]
    assert ids(make_record(image="rundll32.exe", cmd="rundll32.exe shell32.dll,Control_RunDLL")) == []


def test_lsass_with_unexpected_parent_flagged():
    r = make_record(image="lsass.exe", cmd="lsass.exe")
    assert ids(r, make_record(pid=10, image="cmd.exe", created=at(-1000))) == ["L4_PARENT_CHILD_ANOMALY"]


def test_system_binary_outside_system32_flagged():
    r = make_record(image=r"C:\Users\x\svchost.exe", cmd="svchost.exe -k netsvcs")
    assert ids(r, SERVICES) == ["L4_BAD_ARGS_FOR_IMAGE"]


def test_missing_parent_gives_no_parent_signal():
    assert ids(make_record(image="lsass.exe", cmd="lsass.exe"), None) == []


def test_parent_created_after_child_is_ignored_as_pid_reuse():
    r = make_record(image="lsass.exe", cmd="lsass.exe", created=at(0))
    reused = make_record(pid=10, image="cmd.exe", created=at(5000))
    assert ids(r, reused) == []


def masq(image, orig, cmd="x.exe"):
    from dataclasses import replace
    return replace(make_record(image=image, cmd=cmd), original_file_name=orig)


def test_renamed_lolbin_is_flagged_as_masquerade():
    # powershell.exe copied to svchost.exe: PE version resource still says PowerShell.EXE
    assert "L4_IMAGE_MASQUERADE" in ids(masq(r"C:\Temp\svchost.exe", "PowerShell.EXE", "svchost.exe -k x"), SERVICES)


def test_other_tool_pretending_to_be_a_system_binary_is_flagged():
    assert "L4_IMAGE_MASQUERADE" in ids(masq(r"C:\Temp\lsass.exe", "mimi.exe", "lsass.exe"))


def test_matching_or_missing_original_file_name_is_clean():
    assert "L4_IMAGE_MASQUERADE" not in ids(masq(r"C:\Windows\System32\cmd.exe", "Cmd.Exe", "cmd.exe"))
    assert "L4_IMAGE_MASQUERADE" not in ids(masq("cmd.exe", None, "cmd.exe"))
    assert "L4_IMAGE_MASQUERADE" not in ids(masq("cmd.exe", "-", "cmd.exe"))


def test_unrelated_renamed_program_is_not_watched():
    assert "L4_IMAGE_MASQUERADE" not in ids(masq(r"C:\Tools\mytool_v2.exe", "mytool.exe", "mytool_v2.exe"))


def test_basename_only_image_skips_path_rule():
    assert ids(make_record(image="svchost.exe", cmd="svchost.exe -k x"), SERVICES) == []
