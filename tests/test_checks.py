import shutil

import pytest

from app import checks as chk
from app import generator as g
from app.analyzers import analyze_file
from app.models import DetectionRule, ReturnCode


def setup_src(tmp_path, fixture_path, name=None):
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    dest = src / (name or fixture_path.name)
    shutil.copy(fixture_path, dest)
    a = analyze_file(dest)
    return src, a, g.suggest_config(a, dest.name)


def status(items, cid):
    found = [i for i in items if i["id"] == cid]
    assert found, f"no existe la prueba {cid}"
    return found[0]["status"]


def test_msi_all_green(tmp_path, fixtures):
    src, a, c = setup_src(tmp_path, fixtures / "sample.msi")
    items = chk.run_checks(c, a, src)
    s = chk.summarize(items)
    assert s["fail"] == 0 and s["warn"] == 0, [i for i in items if i["status"] in ("fail", "warn")]
    assert s["score"] == 100
    assert len(items) >= 20


def test_unsigned_unknown_exe(tmp_path, fixtures):
    src, a, c = setup_src(tmp_path, fixtures / "plain.exe")
    items = chk.run_checks(c, a, src)
    assert status(items, "sec.signature") == "warn"
    assert status(items, "cmd.silent") == "warn"
    assert status(items, "meta.publisher") == "fail"
    c.install_args = ""
    assert status(chk.run_checks(c, a, src), "cmd.silent") == "fail"


def test_missing_setup_and_commands(tmp_path, fixtures):
    src, a, c = setup_src(tmp_path, fixtures / "sample.msi")
    c.setup_file = "otro.msi"
    c.install_command = ""
    items = chk.run_checks(c, a, src)
    assert status(items, "file.exists") == "fail"
    assert status(items, "cmd.install") == "fail"
    assert chk.summarize(items)["blocking"]


def test_command_length_limit(tmp_path, fixtures):
    src, a, c = setup_src(tmp_path, fixtures / "sample.msi")
    c.install_command = 'msiexec /i "sample.msi" /qn ' + "X=1 " * 300
    assert status(chk.run_checks(c, a, src), "cmd.install") == "fail"


def test_msi_quiet_and_norestart(tmp_path, fixtures):
    src, a, c = setup_src(tmp_path, fixtures / "sample.msi")
    c.install_args = ""                                  # con wrapper, los parámetros van aquí
    items = chk.run_checks(c, a, src)
    assert status(items, "cmd.msi.quiet") == "fail"
    assert status(items, "cmd.norestart") == "warn"
    c.use_wrapper = False
    c.install_command = 'msiexec /i "sample.msi"'
    items = chk.run_checks(c, a, src)
    assert status(items, "cmd.msi.quiet") == "fail"
    assert status(items, "timeout.order") == "warn"      # sin wrapper no hay diagnóstico propio


def test_msi_context_mismatch(tmp_path, fixtures):
    src, a, c = setup_src(tmp_path, fixtures / "sample.msi")
    c.install_context = "user"
    assert status(chk.run_checks(c, a, src), "ctx.msi") == "fail"


def test_bad_product_code(tmp_path, fixtures):
    src, a, c = setup_src(tmp_path, fixtures / "sample.msi")
    c.detection.product_code = "11111111-2222"
    assert status(chk.run_checks(c, a, src), "det.msi") == "fail"
    c.detection.product_code = "{00000000-0000-0000-0000-000000000000}"
    assert status(chk.run_checks(c, a, src), "det.msi.match") == "warn"


@pytest.mark.parametrize("rule,cid,expected", [
    (DetectionRule(type="file", path="Program Files\\App", file_or_folder="a.exe"), "det.file.path", "fail"),
    (DetectionRule(type="file", path="%ProgramFiles%\\App", file_or_folder=""), "det.file.name", "fail"),
    (DetectionRule(type="file", path="C:\\App", file_or_folder="a.exe"), "det.file.path", "pass"),
    (DetectionRule(type="registry", key_path="SOFTWARE\\App"), "det.reg.hive", "fail"),
    (DetectionRule(type="registry", key_path="HKEY_LOCAL_MACHINE\\SOFTWARE\\App",
                   registry_detection="version"), "det.reg.val", "fail"),
    (DetectionRule(type="registry", key_path="HKEY_CURRENT_USER\\SOFTWARE\\App"), "det.reg.ctx", "warn"),
    (DetectionRule(type="script", display_name_match=""), "det.script", "fail"),
    (DetectionRule(type="script", display_name_match="*"), "det.script.wild", "fail"),
    (DetectionRule(type="script", script="Test-Path C:\\x"), "det.script.exit", "warn"),
])
def test_detection_rules(tmp_path, fixtures, rule, cid, expected):
    src, a, c = setup_src(tmp_path, fixtures / "nsis_setup.exe")
    c.detection = rule
    assert status(chk.run_checks(c, a, src), cid) == expected


def test_architecture(tmp_path, fixtures):
    src, a, c = setup_src(tmp_path, fixtures / "sample.msi")
    c.architecture = "x86"
    assert status(chk.run_checks(c, a, src), "arch") == "fail"
    c.architecture = "x64x86"
    assert status(chk.run_checks(c, a, src), "arch") == "warn"


def test_return_codes(tmp_path, fixtures):
    src, a, c = setup_src(tmp_path, fixtures / "sample.msi")
    c.return_codes = [ReturnCode(code=0, type="failed"), ReturnCode(code=0, type="success")]
    items = chk.run_checks(c, a, src)
    assert status(items, "rc.unique") == "fail"
    assert status(items, "rc.reboot") == "warn"


def test_package_hygiene(tmp_path, fixtures):
    src, a, c = setup_src(tmp_path, fixtures / "sample.msi")
    (src / "cert.pfx").write_bytes(b"x")
    (src / "50% off.txt").write_text("x")
    deep = src / ("d" * 100) / ("e" * 100)
    deep.mkdir(parents=True)
    (deep / "f.txt").write_text("x")
    (src / "extra.zip").write_bytes(b"PK")
    items = chk.run_checks(c, a, src)
    assert status(items, "pkg.secrets") == "warn"
    assert status(items, "pkg.names") == "warn"
    assert status(items, "pkg.paths") == "fail"
    assert status(items, "pkg.nested") == "info"


def test_size_limits(tmp_path, fixtures, monkeypatch):
    src, a, c = setup_src(tmp_path, fixtures / "sample.msi")
    monkeypatch.setattr(chk, "INTUNE_MAX_BYTES", 1000)
    assert status(chk.run_checks(c, a, src), "pkg.size") == "fail"
    monkeypatch.setattr(chk, "INTUNE_MAX_BYTES", 10 ** 9)
    monkeypatch.setattr(chk, "LARGE_WARN_BYTES", 1000)
    assert status(chk.run_checks(c, a, src), "pkg.size") == "warn"
    c.min_disk_mb = 0
    assert status(chk.run_checks(c, a, src), "req.disk") == "warn"


def test_version_format(tmp_path, fixtures):
    src, a, c = setup_src(tmp_path, fixtures / "sample.msi")
    c.version = "2.5.1-beta"
    items = chk.run_checks(c, a, src)
    assert status(items, "meta.version") == "warn"
    assert status(items, "meta.version.match") == "warn"


def test_msix_user_context(tmp_path, msix_file):
    src, a, c = setup_src(tmp_path, msix_file)
    c.install_context = "user"
    items = chk.run_checks(c, a, src)
    assert status(items, "ctx.msix") == "fail"
    assert status(items, "cmd.msix") == "info"


def test_dll_rejected(tmp_path, fixtures):
    src, a, c = setup_src(tmp_path, fixtures / "plain.exe")
    a["is_dll"] = True
    assert status(chk.run_checks(c, a, src), "file.dll") == "fail"


def test_powershell_check_reported(tmp_path, fixtures):
    src, a, c = setup_src(tmp_path, fixtures / "nsis_setup.exe")
    st = status(chk.run_checks(c, a, src), "ps.syntax")
    assert st == ("info" if chk._pwsh() is None else "pass")
