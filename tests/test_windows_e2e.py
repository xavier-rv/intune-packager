"""Pruebas REALES de instalación en Windows (se ejecutan en la compilación de GitHub).

Ejecutan el Test-Package.ps1 generado, que instala como SYSTEM (tarea programada) con límite
de tiempo, igual que hará en Windows Sandbox. Requieren Windows, administrador y
RUN_WINDOWS_E2E=1 porque instalan software de verdad en la máquina.
"""
import os
import subprocess
import time

import pytest

from app.jobs import Job
from tests.conftest import upload

pytestmark = pytest.mark.skipif(os.name != "nt" or os.environ.get("RUN_WINDOWS_E2E") != "1",
                                reason="solo en Windows con RUN_WINDOWS_E2E=1 (instala software real)")

LOGS = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Microsoft", "IntuneManagementExtension", "Logs")


def build(client, fixtures, name, **changes):
    job = upload(client, (name, fixtures / name)).json()
    cfg = job["config"] | changes
    if "detection" in changes:
        cfg["detection"] = job["config"]["detection"] | changes["detection"]
    r = client.post(f"/api/jobs/{job['id']}/build", json=cfg)
    assert r.status_code == 200, r.text
    return job["id"]


def run_test_package(client, job_id, minutes, run_as="System"):
    out = Job(job_id).output
    t = time.time()
    p = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                        str(out / "Test-Package.ps1"), "-TimeoutMinutes", str(minutes), "-RunAs", run_as],
                       capture_output=True, text=True, timeout=minutes * 60 * 3 + 300)
    print(p.stdout[-4000:], p.stderr[-2000:])
    result = client.get(f"/api/jobs/{job_id}/sandbox").json()["result"]
    assert result, "Test-Package.ps1 no escribió sandbox-result.json"
    return result, time.time() - t, p.returncode


def alive(image):
    out = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {image}"], capture_output=True, text=True).stdout
    return image.lower() in out.lower()


def test_msi_installs_detects_and_uninstalls_as_system(client, fixtures):
    jid = build(client, fixtures, "sample.msi", install_timeout=5)
    r, secs, code = run_test_package(client, jid, 10)
    assert r["status"] == "passed", r
    assert code == 0
    assert [s["name"] for s in r["steps"]] == [
        "Descifrar y verificar el .intunewin", "Detección previa (no debe estar instalada)", "Instalación",
        "Detección tras instalar", "Desinstalación", "Detección tras desinstalar (no debe detectarse)"]
    assert r["run_as"] == "System"
    assert os.path.exists(Job(jid).output / "sandbox-logs")


def test_msi_with_detection_script_as_system(client, fixtures):
    jid = build(client, fixtures, "sample.msi", install_timeout=5,
                detection={"type": "script", "display_name_match": "Contoso Demo App*", "product_version": "2.5.1",
                           "version_operator": "greaterThanOrEqual"})
    r, _, _ = run_test_package(client, jid, 10)
    assert r["status"] == "passed", r


def test_hung_installer_is_cut_by_wrapper(client, fixtures):
    """Simula ATLAS.ti: el wrapper debe cortar a 1 min, registrar los procesos y cerrar todo el árbol."""
    jid = build(client, fixtures, "hang_setup.exe", install_args="/silent", install_timeout=1,
                detection={"type": "script", "display_name_match": "Hang Test App*"})
    r, secs, code = run_test_package(client, jid, 4)
    assert r["status"] == "failed" and code == 1
    inst = next(s for s in r["steps"] if s["name"] == "Instalación")
    assert not inst["ok"] and "1460" in inst["detail"]
    assert secs < 4 * 60, "debió cortar el wrapper (1 min), no la prueba (4 min)"
    time.sleep(3)
    assert not alive("hang_setup.exe") and not alive("PING.EXE"), "quedaron procesos del instalador vivos"
    log = open(os.path.join(LOGS, "Hang_Test_App_Install.log"), encoding="utf-8-sig").read()
    assert "TIEMPO AGOTADO" in log and "hang_setup.exe" in log and "1460" in log


def test_hung_installer_without_wrapper_is_cut_by_test(client, fixtures):
    jid = build(client, fixtures, "hang_setup.exe", use_wrapper=False, install_args="/silent",
                install_command='"hang_setup.exe"', uninstall_command="cmd.exe /c exit 0",
                detection={"type": "script", "display_name_match": "Hang Test App*"})
    r, secs, _ = run_test_package(client, jid, 1)
    assert r["status"] == "failed"
    inst = next(s for s in r["steps"] if s["name"] == "Instalación")
    assert "no terminó en 1 min" in inst["detail"]
    assert any("hang_setup.exe" in p for p in r["processes"]), r["processes"]
    assert "ventana" in r["hint"]
    time.sleep(3)
    assert not alive("hang_setup.exe"), "la prueba no cerró el instalador colgado"
