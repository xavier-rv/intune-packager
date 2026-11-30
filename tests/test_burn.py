import filecmp
import os
import shutil
import struct

import pytest

from app import cab
from app.analyzers import analyze_file
from app.analyzers.burn import BurnError, extract_package, read_bundle, read_section
from tests.cabwriter import write_cab
from tests.conftest import upload


@pytest.fixture
def bundle(fixtures):
    return fixtures / "burn_bundle.exe"


# ------------------------------------------------------------------ CAB
def test_cab_mszip_multiblock_and_folders(tmp_path):
    big = os.urandom(100_000) + b"texto " * 30_000          # cruza varios bloques de 32 KB
    files_a = [("grande.bin", big), ("vacío.txt", b""), ("sub/carpeta/ñandú.cfg", b"clave=valor\n" * 500)]
    files_b = [("plano.dat", os.urandom(70_000))]
    p = tmp_path / "t.cab"
    write_cab(p, [("mszip", files_a), ("none", files_b)])
    out = cab.extract_to_dir(p, tmp_path / "out")
    assert len(out) == 4
    for name, data in files_a + files_b:
        assert (tmp_path / "out" / name).read_bytes() == data, name


def test_cab_selective_and_rename(tmp_path):
    p = tmp_path / "t.cab"
    write_cab(p, [("mszip", [("a0", b"uno" * 50_000), ("a1", b"dos"), ("a2", b"tres" * 20_000)])])
    out = cab.extract_to_dir(p, tmp_path / "o", only={"a2"}, rename={"a2": "dir\\final.msi"})
    assert [o.relative_to(tmp_path / "o").as_posix() for o in out] == ["dir/final.msi"]
    assert out[0].read_bytes() == b"tres" * 20_000


def test_cab_inside_bigger_file(tmp_path):
    p = tmp_path / "t.cab"
    write_cab(p, [("mszip", [("x", b"hola" * 10_000)])])
    wrapped = tmp_path / "w.bin"
    wrapped.write_bytes(b"\0" * 777 + p.read_bytes() + b"basura")
    out = cab.extract_to_dir(wrapped, tmp_path / "o", base=777)
    assert out[0].read_bytes() == b"hola" * 10_000


def test_cab_errors(tmp_path):
    bad = tmp_path / "bad.cab"
    bad.write_bytes(b"no soy un cab")
    with pytest.raises(cab.CabError):
        cab.extract_to_dir(bad, tmp_path / "o")
    p = tmp_path / "t.cab"
    write_cab(p, [("mszip", [("x", os.urandom(80_000))])])
    data = p.read_bytes()
    (tmp_path / "trunc.cab").write_bytes(data[: len(data) // 2])
    with pytest.raises(cab.CabError):
        cab.extract_to_dir(tmp_path / "trunc.cab", tmp_path / "o2")


def test_cab_unsupported_compression_uses_system_tool(tmp_path):
    p = tmp_path / "lzx.cab"
    write_cab(p, [("lzx", [("x", b"datos")])])
    with open(p, "rb") as fh:
        c = cab.read_cabinet(fh)
        with pytest.raises(cab.UnsupportedCompression):
            cab.extract(fh, c, lambda f: open(tmp_path / "x", "wb"))
    # El fichero no es LZX real: la herramienta del sistema (si existe) debe fallar con un error controlado
    if shutil.which("cabextract") or os.name == "nt":
        with pytest.raises(cab.CabError):
            cab.extract_to_dir(p, tmp_path / "o")


@pytest.mark.skipif(not shutil.which("cabextract"), reason="cabextract no disponible")
def test_cab_matches_cabextract(tmp_path, bundle):
    """Contraste con una herramienta independiente sobre el contenedor real del bundle."""
    import subprocess
    sec = read_section(bundle)
    base = sec["stub_size"] + sec["container_sizes"][0]
    raw = bundle.read_bytes()[base: base + sec["container_sizes"][1]]
    (tmp_path / "att.cab").write_bytes(raw)
    subprocess.run(["cabextract", "-q", "-d", str(tmp_path / "ref"), str(tmp_path / "att.cab")], check=True)
    cab.extract_to_dir(tmp_path / "att.cab", tmp_path / "mine")
    for f in (tmp_path / "ref").iterdir():
        assert filecmp.cmp(f, tmp_path / "mine" / f.name, shallow=False)


# ------------------------------------------------------------------ Burn
def test_read_section(bundle):
    sec = read_section(bundle)
    assert sec["version"] == 2
    assert sec["bundle_guid"] == "{3D1C9A52-7B61-4C2E-9A77-0F1E2D3C4B5A}"
    assert len(sec["container_sizes"]) == 2
    assert sec["stub_size"] + sum(sec["container_sizes"]) == bundle.stat().st_size


def test_read_bundle(bundle):
    b = read_bundle(bundle)
    assert b["name"] == "Contoso Suite 5" and b["version"] == "5.1.0.100"
    assert b["publisher"] == "Contoso Software GmbH"
    assert b["managed_ba"] is True
    assert b["main_package"] == "ContosoInstaller"
    pk = {p["id"]: p for p in b["packages"]}
    assert pk["MbaPrereq"]["permanent"] and pk["MbaPrereq"]["install_args"] == "/q /norestart"
    main = pk["ContosoInstaller"]
    assert main["type"] == "msi" and main["embedded"] and not main["permanent"]
    assert main["product_code"] == "{11111111-2222-3333-4444-555555555555}"
    assert {"name": "INSTALLFOLDER", "value": "C:\\Program Files\\Contoso\\Suite 5"} in main["msi_properties"]
    assert main["unresolved_properties"] == ["SOURCEDIR"]
    assert pk["OnlineExtra"]["embedded"] is False


def test_extract_main_package(bundle, fixtures, tmp_path):
    b = read_bundle(bundle)
    out = extract_package(bundle, b, "ContosoInstaller", tmp_path)
    assert sorted(o.name for o in out) == ["ContosoInstaller.msi", "cab1.cab"]
    assert filecmp.cmp(tmp_path / "ContosoInstaller.msi", fixtures / "sample.msi", shallow=False)


def test_extract_prereq_with_subfolder(bundle, fixtures, tmp_path):
    b = read_bundle(bundle)
    out = extract_package(bundle, b, "MbaPrereq", tmp_path)
    assert out[0].relative_to(tmp_path).as_posix() == "redist/NDP48-x86-x64-AllOS-ENU.exe"
    assert filecmp.cmp(out[0], fixtures / "plain.exe", shallow=False)


def test_extract_rejects_external_and_unknown(bundle, tmp_path):
    b = read_bundle(bundle)
    with pytest.raises(BurnError, match="no va dentro"):
        extract_package(bundle, b, "OnlineExtra", tmp_path)
    with pytest.raises(BurnError):
        extract_package(bundle, b, "NoExiste", tmp_path)


def test_not_a_bundle(fixtures):
    with pytest.raises(BurnError):
        read_section(fixtures / "plain.exe")


def test_corrupt_bundle_does_not_break_analysis(bundle, tmp_path):
    data = bytearray(bundle.read_bytes())
    sec = read_section(bundle)
    trunc = tmp_path / "trunc.exe"
    trunc.write_bytes(bytes(data[: sec["stub_size"] + 100]))
    a = analyze_file(trunc)
    assert a["parse_ok"] and a["framework"]["id"] == "wix_burn"
    assert "error" in a["burn"]
    # cabecera con tamaño de motor incorrecto
    pos = bytes(data).find(struct.pack("<II", 0x00F14300, 2))
    struct.pack_into("<I", data, pos + 24, 1234)
    bad = tmp_path / "bad.exe"
    bad.write_bytes(bytes(data))
    with pytest.raises(BurnError):
        read_bundle(bad)


def test_analysis_includes_bundle(bundle):
    a = analyze_file(bundle)
    assert a["burn"]["main_package"] == "ContosoInstaller"


# ------------------------------------------------------------------ flujo completo
def test_api_extract_flow(client, bundle, tmp_path):
    job = upload(client, ("ContosoSuite.exe", bundle)).json()
    jid = job["id"]
    ba = [c for c in job["checks"] if c["id"] == "burn.ba"]
    assert ba and ba[0]["status"] == "warn"
    assert "/log" in client.post(f"/api/jobs/{jid}/preview", json=job["config"]).json()["Install.ps1"]

    r = client.post(f"/api/jobs/{jid}/extract-burn", json={})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["config"]["setup_file"] == "ContosoInstaller.msi"
    assert {f["path"] for f in d["files"]} == {"ContosoInstaller.msi", "cab1.cab"}     # el bundle se elimina
    args = d["config"]["install_args"]
    assert args.startswith("/qn /norestart")
    assert 'INSTALLFOLDER="C:\\Program Files\\Contoso\\Suite 5"' in args
    assert "ARPSYSTEMCOMPONENT" not in args                     # ocultaría la app en "Aplicaciones instaladas"
    install_ps1 = client.post(f"/api/jobs/{jid}/preview", json=d["config"]).json()["Install.ps1"]
    assert "msiexec.exe" in install_ps1 and "INSTALLFOLDER" in install_ps1
    assert d["config"]["detection"]["type"] == "msi"
    assert d["config"]["detection"]["product_code"] == "{11111111-2222-3333-4444-555555555555}"
    ext = d["analysis"]["extracted_from"]
    assert ext["excluded_properties"] == ["ARPSYSTEMCOMPONENT"]
    assert {s["id"] for s in ext["skipped"]} >= {"MbaPrereq", "MicrosoftEdgeWebView2RuntimeInstallerX64.exe"}
    ids = {c["id"]: c["status"] for c in d["checks"]}
    assert ids["burn.extracted"] == "info" and ids["burn.props"] == "warn"
    assert d["summary"]["can_upload"]

    b = client.post(f"/api/jobs/{jid}/build", json=d["config"]).json()
    assert b["verification"]["ok"]
    assert b["intunewin"] == "ContosoInstaller.intunewin"
    # Ya no es un bundle: extraer otra vez no tiene sentido
    assert client.post(f"/api/jobs/{jid}/extract-burn", json={}).status_code == 400


def test_api_extract_specific_exe_package(client, bundle):
    job = upload(client, ("ContosoSuite.exe", bundle)).json()
    d = client.post(f"/api/jobs/{job['id']}/extract-burn", json={"package_id": "MbaPrereq"}).json()
    assert d["config"]["setup_file"] == "redist/NDP48-x86-x64-AllOS-ENU.exe"
    assert d["config"]["install_args"] == "/q /norestart"


def test_api_extract_errors(client, bundle, fixtures):
    job = upload(client, ("ContosoSuite.exe", bundle)).json()
    assert client.post(f"/api/jobs/{job['id']}/extract-burn", json={"package_id": "OnlineExtra"}).status_code == 400
    assert client.post(f"/api/jobs/{job['id']}/extract-burn", json={"package_id": "Nada"}).status_code == 400
    plain = upload(client, ("setup.exe", fixtures / "nsis_setup.exe")).json()
    r = client.post(f"/api/jobs/{plain['id']}/extract-burn", json={})
    assert r.status_code == 400 and "Burn" in r.json()["detail"]
