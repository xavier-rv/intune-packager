import base64
import hashlib
import hmac
import io
import os
import zipfile
from xml.etree import ElementTree as ET

import pytest
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from app.analyzers import analyze_file
from app.intunewin import CONTENT_PATH, METADATA_PATH, build_intunewin, verify_intunewin


@pytest.fixture
def source(tmp_path, fixtures):
    src = tmp_path / "src"
    (src / "files").mkdir(parents=True)
    (src / "setup.exe").write_bytes((fixtures / "nsis_setup.exe").read_bytes())
    (src / "files" / "config.json").write_text('{"a": 1}')
    (src / "files" / "big.bin").write_bytes(os.urandom(3 * 1024 * 1024 + 7))  # no múltiplo de 16
    return src


def _manual_decrypt(pkg):
    """Implementación independiente del formato, tal como lo hace Intune."""
    with zipfile.ZipFile(pkg) as z:
        xml = ET.fromstring(z.read(METADATA_PATH))
        blob = z.read(CONTENT_PATH)
    enc = xml.find("EncryptionInfo")
    key = base64.b64decode(enc.findtext("EncryptionKey"))
    mac_key = base64.b64decode(enc.findtext("MacKey"))
    iv = base64.b64decode(enc.findtext("InitializationVector"))
    assert blob[32:48] == iv
    assert hmac.new(mac_key, blob[32:], hashlib.sha256).digest() == blob[:32] == base64.b64decode(enc.findtext("Mac"))
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = d.update(blob[48:]) + d.finalize()
    u = padding.PKCS7(128).unpadder()
    plain = u.update(padded) + u.finalize()
    assert hashlib.sha256(plain).digest() == base64.b64decode(enc.findtext("FileDigest"))
    assert len(plain) == int(xml.findtext("UnencryptedContentSize"))
    return xml, zipfile.ZipFile(io.BytesIO(plain))


def test_roundtrip(source, tmp_path):
    pkg = build_intunewin(source, "setup.exe", tmp_path / "out")
    assert pkg.name == "setup.intunewin"
    xml, inner = _manual_decrypt(pkg)
    assert xml.findtext("SetupFile") == "setup.exe"
    assert xml.findtext("FileName") == "IntunePackage.intunewin"
    assert xml.find("EncryptionInfo/ProfileIdentifier").text == "ProfileVersion1"
    assert xml.find("EncryptionInfo/FileDigestAlgorithm").text == "SHA256"
    assert xml.find("MsiInfo") is None
    assert sorted(inner.namelist()) == ["files/big.bin", "files/config.json", "setup.exe"]
    assert inner.read("files/big.bin") == (source / "files" / "big.bin").read_bytes()


def test_outer_zip_layout(source, tmp_path):
    pkg = build_intunewin(source, "setup.exe", tmp_path / "out")
    with zipfile.ZipFile(pkg) as z:
        assert z.namelist() == [CONTENT_PATH, METADATA_PATH]
        assert all(i.compress_type == zipfile.ZIP_STORED for i in z.infolist())


def test_verify_ok(source, tmp_path):
    pkg = build_intunewin(source, "setup.exe", tmp_path / "out")
    extract = tmp_path / "extract"
    res = verify_intunewin(pkg, expected_setup="setup.exe", extract_to=extract)
    assert res["ok"], res["steps"]
    assert (extract / "files" / "config.json").read_text() == '{"a": 1}'
    assert len(res["steps"]) >= 9


def test_keys_are_unique_per_build(source, tmp_path):
    a = build_intunewin(source, "setup.exe", tmp_path / "a")
    b = build_intunewin(source, "setup.exe", tmp_path / "b")
    ka = zipfile.ZipFile(a).read(METADATA_PATH)
    kb = zipfile.ZipFile(b).read(METADATA_PATH)
    assert ET.fromstring(ka).findtext(".//EncryptionKey") != ET.fromstring(kb).findtext(".//EncryptionKey")


def test_tampered_content_detected(source, tmp_path):
    pkg = build_intunewin(source, "setup.exe", tmp_path / "out")
    with zipfile.ZipFile(pkg) as z:
        blob = bytearray(z.read(CONTENT_PATH))
        meta = z.read(METADATA_PATH)
    blob[5000] ^= 0xFF
    bad = tmp_path / "bad.intunewin"
    with zipfile.ZipFile(bad, "w") as z:
        z.writestr(CONTENT_PATH, bytes(blob))
        z.writestr(METADATA_PATH, meta)
    res = verify_intunewin(bad)
    assert not res["ok"]
    assert any(s["name"].startswith("HMAC") and not s["ok"] for s in res["steps"])


def test_not_a_package(tmp_path):
    f = tmp_path / "x.intunewin"
    f.write_bytes(b"hola")
    assert verify_intunewin(f)["ok"] is False
    with zipfile.ZipFile(f, "w") as z:
        z.writestr("otra.txt", "x")
    assert verify_intunewin(f)["ok"] is False


def test_msi_info(tmp_path, fixtures):
    src = tmp_path / "src"
    src.mkdir()
    (src / "sample.msi").write_bytes((fixtures / "sample.msi").read_bytes())
    info = analyze_file(src / "sample.msi")
    pkg = build_intunewin(src, "sample.msi", tmp_path / "out", info)
    xml, _ = _manual_decrypt(pkg)
    mi = xml.find("MsiInfo")
    assert mi.findtext("MsiProductCode") == "{11111111-2222-3333-4444-555555555555}"
    assert mi.findtext("MsiProductVersion") == "2.5.1"
    assert mi.findtext("MsiExecutionContext") == "System"
    assert mi.findtext("MsiIsMachineInstall") == "true"
    assert mi.findtext("MsiPublisher") == "Contoso Ltd"


def test_setup_in_subfolder(source, tmp_path):
    (source / "bin").mkdir()
    (source / "bin" / "inst.exe").write_bytes(b"MZ")
    pkg = build_intunewin(source, "bin/inst.exe", tmp_path / "out")
    assert pkg.name == "inst.intunewin"
    xml, _ = _manual_decrypt(pkg)
    assert xml.findtext("Name") == "inst.exe"
    assert xml.findtext("SetupFile") == "bin\\inst.exe"
    assert verify_intunewin(pkg, expected_setup="bin\\inst.exe")["ok"]


def test_missing_setup(source, tmp_path):
    with pytest.raises(FileNotFoundError):
        build_intunewin(source, "nope.exe", tmp_path / "out")


def test_special_chars_escaped(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a&b.exe").write_bytes(b"MZ")
    pkg = build_intunewin(src, "a&b.exe", tmp_path / "out")
    assert verify_intunewin(pkg, expected_setup="a&b.exe")["ok"]
