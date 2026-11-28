import io
import zipfile

from app.intunewin import verify_intunewin
from tests.conftest import upload


def test_system(client):
    r = client.get("/api/system")
    assert r.status_code == 200 and "powershell" in r.json()


def test_index_served(client):
    r = client.get("/")
    assert r.status_code == 200 and "Intune Packager" in r.text
    assert client.get("/app.js").status_code == 200
    assert client.get("/app.css").status_code == 200


def test_full_flow_msi(client, fixtures, tmp_path):
    r = upload(client, ("sample.msi", fixtures / "sample.msi"))
    assert r.status_code == 200, r.text
    job = r.json()
    jid, cfg = job["id"], job["config"]
    assert job["analysis"]["product_code"] == "{11111111-2222-3333-4444-555555555555}"

    r = client.post(f"/api/jobs/{jid}/preview", json=cfg)
    assert set(r.json()) >= {"Upload-ToIntune.ps1", "win32LobApp.json", "Test-Package.ps1"}

    r = client.post(f"/api/jobs/{jid}/checks", json=cfg)
    assert r.json()["summary"]["blocking"] is False

    r = client.post(f"/api/jobs/{jid}/build", json=cfg)
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["verification"]["ok"]
    assert b["intunewin"] == "sample.intunewin"
    for f in ("README.md", "Upload-ToIntune.ps1", "win32LobApp.json", "report.json",
              "Test-InSandbox.wsb", "Test-Package.ps1", "Start-SandboxTest.cmd"):
        assert f in b["outputs"]

    r = client.get(f"/api/jobs/{jid}/download/sample.intunewin")
    pkg = tmp_path / "dl.intunewin"
    pkg.write_bytes(r.content)
    assert verify_intunewin(pkg, expected_setup="sample.msi")["ok"]

    r = client.get(f"/api/jobs/{jid}/download/bundle")
    z = zipfile.ZipFile(io.BytesIO(r.content))
    names = z.namelist()
    assert "sample.intunewin" in names and "README.md" in names
    assert not any(n.startswith("source/") for n in names)

    hist = client.get("/api/jobs").json()
    assert hist[0]["id"] == jid and hist[0]["status"] == "built"


def test_exe_with_wrapper_build(client, fixtures):
    job = upload(client, ("signed_setup.exe", fixtures / "signed_setup.exe"),
                 ("config/settings.ini", b"[a]\nb=1\n")).json()
    assert job["config"]["setup_file"] == "signed_setup.exe"
    b = client.post(f"/api/jobs/{job['id']}/build", json=job["config"]).json()
    assert b["verification"]["ok"]
    assert "Detect.ps1" in b["outputs"]
    st = client.get(f"/api/jobs/{job['id']}").json()
    assert st["status"] == "built"
    assert {f["path"] for f in st["files"]} == {"signed_setup.exe", "config/settings.ini"}


def test_build_blocked_by_failures(client, fixtures):
    job = upload(client, ("plain.exe", fixtures / "plain.exe")).json()
    r = client.post(f"/api/jobs/{job['id']}/build", json=job["config"])
    assert r.status_code == 422
    assert r.json()["summary"]["fail"] >= 1
    assert client.get(f"/api/jobs/{job['id']}/download/bundle").status_code == 404
    cfg = job["config"] | {"publisher": "Fabrikam", "version": "1.0"}
    assert client.post(f"/api/jobs/{job['id']}/build", json=cfg).status_code == 200


def test_zip_is_expanded(client, fixtures):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.write(fixtures / "sample.msi", "ContosoApp/sample.msi")
        z.writestr("ContosoApp/transforms/es.mst", b"x")
    job = upload(client, ("ContosoApp.zip", buf.getvalue()))
    assert job.status_code == 200, job.text
    job = job.json()
    assert job["expanded_zip"] is True
    assert {f["path"] for f in job["files"]} == {"sample.msi", "transforms/es.mst"}
    assert job["config"]["setup_file"] == "sample.msi"


def test_change_setup_file(client, fixtures):
    job = upload(client, ("sample.msi", fixtures / "sample.msi"),
                 ("setup.exe", fixtures / "nsis_setup.exe")).json()
    first = job["config"]["setup_file"]
    other = "sample.msi" if first == "setup.exe" else "setup.exe"
    r = client.post(f"/api/jobs/{job['id']}/analyze", json={"setup_file": other})
    assert r.json()["config"]["setup_file"] == other


def test_add_and_remove_files(client, fixtures):
    job = upload(client, ("sample.msi", fixtures / "sample.msi")).json()
    r = client.post(f"/api/jobs/{job['id']}/files", files=[("files", ("extra.txt", io.BytesIO(b"x")))])
    assert {f["path"] for f in r.json()["files"]} == {"sample.msi", "extra.txt"}
    r = client.delete(f"/api/jobs/{job['id']}/files", params={"path": "extra.txt"})
    assert {f["path"] for f in r.json()["files"]} == {"sample.msi"}


def test_path_traversal_is_neutralized(client, fixtures, tmp_path):
    job = upload(client, ("sample.msi", fixtures / "sample.msi"),
                 ("../../../evil.txt", b"x"), ("..\\..\\win.ini", b"y")).json()
    paths = {f["path"] for f in job["files"]}
    assert paths == {"sample.msi", "evil.txt", "win.ini"}
    r = client.get(f"/api/jobs/{job['id']}/download/..%2F..%2Fjob.json")
    assert r.status_code == 404


def test_zip_slip_neutralized(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../../outside.ps1", "Write-Output 1")
    job = upload(client, ("x.zip", buf.getvalue())).json()
    assert [f["path"] for f in job["files"]] == ["outside.ps1"]


def test_no_installer(client):
    r = upload(client, ("notes.txt", b"hola"))
    assert r.status_code == 400
    assert "instalador" in r.json()["detail"]
    assert client.get("/api/jobs").json() == []


def test_invalid_job_id(client):
    assert client.get("/api/jobs/../../etc").status_code == 404
    assert client.get("/api/jobs/zzzzzzzzzzzz").status_code == 404
    assert client.get("/api/jobs/0123456789ab").status_code == 404


def test_icon(client, fixtures):
    job = upload(client, ("sample.msi", fixtures / "sample.msi")).json()
    bad = client.post(f"/api/jobs/{job['id']}/icon", files={"file": ("a.png", io.BytesIO(b"GIF89a"))})
    assert bad.status_code == 400
    png = b"\x89PNG\r\n\x1a\n" + b"\0" * 30
    assert client.post(f"/api/jobs/{job['id']}/icon", files={"file": ("a.png", io.BytesIO(png))}).status_code == 200
    assert client.get(f"/api/jobs/{job['id']}/icon").content == png
    b = client.post(f"/api/jobs/{job['id']}/build", json=job["config"]).json()
    assert "icon.png" in b["outputs"]


def test_invalid_config_rejected(client, fixtures):
    job = upload(client, ("sample.msi", fixtures / "sample.msi")).json()
    cfg = job["config"] | {"install_context": "admin"}
    assert client.post(f"/api/jobs/{job['id']}/checks", json=cfg).status_code == 422


def test_delete_job(client, fixtures):
    job = upload(client, ("sample.msi", fixtures / "sample.msi")).json()
    assert client.delete(f"/api/jobs/{job['id']}").json() == {"ok": True}
    assert client.get(f"/api/jobs/{job['id']}").status_code == 404


def test_sandbox_not_windows(client, fixtures):
    import os
    job = upload(client, ("sample.msi", fixtures / "sample.msi")).json()
    r = client.post(f"/api/jobs/{job['id']}/sandbox")
    if os.name != "nt":
        assert r.status_code == 400


def test_generated_windows_files_format(client, fixtures):
    import json
    from xml.etree import ElementTree as ET
    job = upload(client, ("signed_setup.exe", fixtures / "signed_setup.exe")).json()
    client.post(f"/api/jobs/{job['id']}/build", json=job["config"])
    get = lambda n: client.get(f"/api/jobs/{job['id']}/download/{n}").content  # noqa: E731
    cmd = get("Start-SandboxTest.cmd")
    cmd.decode("ascii")                                   # cmd.exe no soporta UTF-8 sin chcp
    assert b"\r\n" in cmd and b"\n" not in cmd.replace(b"\r\n", b"")
    wsb = ET.fromstring(get("Test-InSandbox.wsb"))
    assert wsb.find("MappedFolders/MappedFolder/SandboxFolder").text == "C:\\Package"
    assert "Test-Package.ps1" in wsb.find("LogonCommand/Command").text
    for ps in ("Detect.ps1", "Upload-ToIntune.ps1", "Test-Package.ps1"):
        assert get(ps).startswith(b"\xef\xbb\xbf"), f"{ps} sin BOM: PowerShell 5.1 leería mal los acentos"
    report = json.loads(get("report.json"))
    assert report["verification"]["ok"] and report["summary"]["fail"] == 0
    body = json.loads(get("win32LobApp.json"))
    assert body["fileName"] == "signed_setup.intunewin"


def test_verdict_on_upload(client, fixtures):
    s = upload(client, ("sample.msi", fixtures / "sample.msi")).json()["summary"]
    assert s["verdict"] == "apto" and s["can_upload"] and s["blockers"] == []
    s = upload(client, ("signed_setup.exe", fixtures / "signed_setup.exe")).json()["summary"]
    assert s["can_upload"]
    job = upload(client, ("plain.exe", fixtures / "plain.exe")).json()
    s = job["summary"]
    assert s["verdict"] == "no_apto" and not s["can_upload"]
    assert any("Editor" in b["name"] for b in s["blockers"])
    fixed = job["config"] | {"publisher": "Fabrikam", "version": "1.0"}
    s = client.post(f"/api/jobs/{job['id']}/checks", json=fixed).json()["summary"]
    assert s["can_upload"] and s["verdict"] == "apto_con_avisos" and s["warnings"]


def test_wrapper_never_overwrites_uploaded_files(client, fixtures):
    """El staging usa enlaces duros: escribir el wrapper no debe modificar el Install.ps1 original."""
    job = upload(client, ("signed_setup.exe", fixtures / "signed_setup.exe"),
                 ("Install.ps1", b"# ORIGINAL DEL USUARIO")).json()
    assert client.post(f"/api/jobs/{job['id']}/build", json=job["config"]).status_code == 200
    from app.jobs import Job
    assert (Job(job["id"]).source / "Install.ps1").read_bytes() == b"# ORIGINAL DEL USUARIO"
