import zipfile

from app.analyzers import analyze_file, pick_setup_file, sniff_type
from app.analyzers.msi import MsiReader, decode_stream_name


def test_msi_properties(fixtures):
    a = analyze_file(fixtures / "sample.msi")
    assert a["parse_ok"], a.get("parse_error")
    assert a["type"] == "msi"
    assert a["product_name"] == "Contoso Demo App"
    assert a["product_version"] == "2.5.1"
    assert a["manufacturer"] == "Contoso Ltd"
    assert a["product_code"] == "{11111111-2222-3333-4444-555555555555}"
    assert a["upgrade_code"] == "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"
    assert a["package_code"].startswith("{") and len(a["package_code"]) == 38
    assert a["architecture"] == "x64"
    assert a["execution_context"] == "System"
    assert a["includes_services"] is False


def test_msi_reader_tables(fixtures):
    with MsiReader(fixtures / "sample.msi") as r:
        assert "!Property" in r.streams
        assert r.has_table("File")
        assert not r.has_table("ServiceInstall")


def test_stream_name_decoding():
    assert decode_stream_name("䡀㼿䕷䑬") .startswith("!")
    assert decode_stream_name("plain") == "plain"


def test_exe_version_and_framework(fixtures):
    a = analyze_file(fixtures / "nsis_setup.exe")
    assert a["parse_ok"]
    assert a["product_name"] == "Fabrikam Tool"
    assert a["product_version"] == "3.1.4.0"
    assert a["manufacturer"] == "Fabrikam Inc"
    assert a["architecture"] == "x64"
    assert a["framework"]["id"] == "nsis"
    assert a["framework"]["silent_install"] == "/S"
    assert a["signature"]["signed"] is False


def test_exe_signature(fixtures):
    a = analyze_file(fixtures / "signed_setup.exe")
    sig = a["signature"]
    assert sig["signed"] is True
    assert sig["signer"] == "Fabrikam Code Signing Test"
    assert sig["valid_to"].startswith("20")


def test_exe_unknown_framework(fixtures):
    a = analyze_file(fixtures / "plain.exe")
    assert a["parse_ok"]
    assert a["framework"] is None
    assert a["product_name"] == ""


def test_msix(msix_file):
    a = analyze_file(msix_file)
    assert a["type"] == "msix"
    assert a["product_name"] == "Contoso Notes"
    assert a["manufacturer"] == "Contoso Corp"
    assert a["product_version"] == "4.2.0.0"
    assert a["identity_name"] == "Contoso.Notes"
    assert a["architecture"] == "x64"


def test_scripts(tmp_path):
    ps = tmp_path / "Configure-Proxy.ps1"
    ps.write_text("#Requires -RunAsAdministrator\nWrite-Output 'hola'\n")
    a = analyze_file(ps)
    assert a["type"] == "ps1" and a["requires_admin"] and not a["signed"]
    for ext, kind in ((".cmd", "cmd"), (".bat", "cmd"), (".vbs", "vbs"), (".reg", "reg")):
        f = tmp_path / f"x{ext}"
        f.write_text("echo")
        assert analyze_file(f)["type"] == kind


def test_sniff_by_magic_not_extension(tmp_path, fixtures):
    fake = tmp_path / "installer.bin"
    fake.write_bytes((fixtures / "plain.exe").read_bytes())
    assert sniff_type(fake) == "exe"
    z = tmp_path / "bundle.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("a.txt", "x")
    assert sniff_type(z) == "zip"


def test_corrupt_files_do_not_crash(tmp_path):
    bad = tmp_path / "broken.exe"
    bad.write_bytes(b"MZ" + b"\xff" * 50)
    a = analyze_file(bad)
    assert a["parse_ok"] is False and a["parse_error"]
    bad_msi = tmp_path / "broken.msi"
    bad_msi.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 100)
    assert analyze_file(bad_msi)["parse_ok"] is False


def test_pick_setup_prefers_msi_and_setup_names(tmp_path, fixtures):
    (tmp_path / "sub").mkdir()
    (tmp_path / "readme.txt").write_text("x")
    (tmp_path / "helper.exe").write_bytes((fixtures / "plain.exe").read_bytes())
    (tmp_path / "setup.exe").write_bytes((fixtures / "plain.exe").read_bytes())
    (tmp_path / "uninstall.exe").write_bytes((fixtures / "plain.exe").read_bytes())
    (tmp_path / "sub" / "app.msi").write_bytes((fixtures / "sample.msi").read_bytes())
    files = list(tmp_path.rglob("*"))
    files = [f for f in files if f.is_file()]
    assert pick_setup_file(files).name == "setup.exe"   # raíz antes que subcarpetas
    (tmp_path / "product.msi").write_bytes((fixtures / "sample.msi").read_bytes())
    files.append(tmp_path / "product.msi")
    assert pick_setup_file(files).name == "setup.exe"   # nombre "setup" gana
    assert pick_setup_file([tmp_path / "readme.txt"]) is None
