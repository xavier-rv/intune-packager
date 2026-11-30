"""Prueba real de instalación: lectura del resultado de Test-Package.ps1, API y almacenamiento."""
import io
import json

import pytest

from app.jobs import Job, normalize_test_result
from tests.conftest import upload

PS_RESULT = {
    "App": "Contoso Demo App", "Status": "failed", "RunAs": "System", "TimeoutMinutes": 35,
    "Computer": "SANDBOX", "Started": "2026-11-30T10:00:00", "Updated": "2026-11-30T10:36:00", "Current": None,
    "Steps": [
        {"Name": "Descifrar y verificar el .intunewin", "Ok": True, "Detail": "HMAC True", "Seconds": 3.1},
        {"Name": "Instalación", "Ok": False, "Detail": "el wrapper lo cortó por tiempo (código 1460)", "Seconds": 1800},
    ],
    "Verdict": "Falló: Instalación", "Hint": "El instalador no terminó…",
    "Processes": "setup.exe (PID 4) : setup.exe /quiet",
}


def test_normalize_powershell_json():
    r = normalize_test_result(PS_RESULT)
    assert r["status"] == "failed" and r["run_as"] == "System" and r["timeout_minutes"] == 35
    assert r["steps"][1] == {"name": "Instalación", "ok": False,
                             "detail": "el wrapper lo cortó por tiempo (código 1460)", "seconds": 1800}
    assert r["processes"] == ["setup.exe (PID 4) : setup.exe /quiet"]     # cadena suelta → lista


def test_normalize_single_step_object():
    raw = dict(PS_RESULT, Status="running", Steps={"Name": "Descifrar", "Ok": True, "Detail": "", "Seconds": 1})
    r = normalize_test_result(raw)
    assert len(r["steps"]) == 1 and r["steps"][0]["ok"]


def test_normalize_rejects_garbage():
    with pytest.raises(ValueError):
        normalize_test_result({"Status": "quizás"})


@pytest.fixture
def built(client, fixtures):
    job = upload(client, ("sample.msi", fixtures / "sample.msi")).json()
    assert client.post(f"/api/jobs/{job['id']}/build", json=job["config"]).status_code == 200
    return client, job


def write_result(job_id, data, bom=True):
    path = Job(job_id).sandbox_result_path
    text = json.dumps(data, ensure_ascii=False)
    path.write_bytes((b"\xef\xbb\xbf" if bom else b"") + text.encode("utf-8"))   # PowerShell 5.1 escribe con BOM


def test_status_lifecycle(built):
    client, job = built
    jid = job["id"]
    assert client.get(f"/api/jobs/{jid}/sandbox").json()["result"] is None
    write_result(jid, dict(PS_RESULT, Status="running", Current="Instalación", Steps=PS_RESULT["Steps"][:1]))
    st = client.get(f"/api/jobs/{jid}/sandbox").json()
    assert st["result"]["status"] == "running" and st["result"]["current"] == "Instalación"
    assert "sandbox" not in Job(jid).meta()                       # lo provisional no se guarda
    write_result(jid, PS_RESULT)
    assert client.get(f"/api/jobs/{jid}/sandbox").json()["result"]["status"] == "failed"
    assert Job(jid).meta()["sandbox"]["status"] == "failed"     # el final sí
    # Un fichero a medio escribir no rompe nada: se devuelve lo último guardado
    Job(jid).sandbox_result_path.write_text('{"Status": "pas')
    assert client.get(f"/api/jobs/{jid}/sandbox").json()["result"]["status"] == "failed"
    # Regenerar el paquete invalida el resultado anterior
    client.post(f"/api/jobs/{jid}/build", json=job["config"])
    assert client.get(f"/api/jobs/{jid}/sandbox").json()["result"] is None


def test_import_result(built):
    client, job = built
    jid = job["id"]
    data = json.dumps(dict(PS_RESULT, Status="passed", Verdict="ok")).encode("utf-8-sig")
    r = client.post(f"/api/jobs/{jid}/sandbox/result", files={"file": ("sandbox-result.json", io.BytesIO(data))})
    assert r.status_code == 200 and r.json()["result"]["status"] == "passed"
    assert client.get(f"/api/jobs/{jid}/sandbox").json()["result"]["status"] == "passed"
    other = json.dumps(dict(PS_RESULT, App="Otra app")).encode()
    r = client.post(f"/api/jobs/{jid}/sandbox/result", files={"file": ("x.json", io.BytesIO(other))})
    assert "Otra app" in r.json()["result"]["warning"]
    bad = client.post(f"/api/jobs/{jid}/sandbox/result", files={"file": ("x.json", io.BytesIO(b"no es json"))})
    assert bad.status_code == 400


def test_launch_requires_windows(built):
    import os
    client, job = built
    if os.name != "nt":
        r = client.post(f"/api/jobs/{job['id']}/sandbox")
        assert r.status_code == 400 and "Windows" in r.json()["detail"]
