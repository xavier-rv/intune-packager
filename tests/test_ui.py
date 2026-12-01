"""Pruebas de extremo a extremo de la interfaz con un navegador real (Playwright).
Se omiten si Playwright/Chromium no están instalados."""
import socket
import threading
import time
import zipfile

import pytest

playwright = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    import os
    os.environ["INTUNE_PACKAGER_DATA"] = str(tmp_path_factory.mktemp("uidata"))
    import importlib

    import uvicorn

    import app.jobs
    import app.main
    importlib.reload(app.jobs)
    importlib.reload(app.main)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(app.main.app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True
    t.join(5)


@pytest.fixture(scope="module")
def browser():
    with playwright.sync_playwright() as p:
        import os
        b = None
        for kwargs in ({}, {"executable_path": os.environ.get("CHROMIUM_PATH", "/opt/pw-browsers/chromium")}):
            try:
                b = p.chromium.launch(**kwargs)
                break
            except Exception as exc:  # navegador no instalado
                err = exc
        if b is None:
            pytest.skip(f"Chromium no disponible: {err}")
        yield b
        b.close()


@pytest.fixture
def page(browser, server):
    ctx = browser.new_context(viewport={"width": 1400, "height": 950}, accept_downloads=True)
    pg = ctx.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda m: m.type == "error" and errors.append(m.text))
    pg.goto(server)
    yield pg
    # Los 4xx esperados (p. ej. bloqueo por pruebas) se registran como error de recurso; los ignoramos
    real = [e for e in errors if "Failed to load resource" not in e]
    assert not real, real
    ctx.close()


def visible_panel(pg):
    return pg.locator(".panel:not(.hidden)").get_attribute("data-panel")


def test_msi_happy_path(page, fixtures):
    page.set_input_files("#fileInput", str(fixtures / "sample.msi"))
    page.wait_for_selector('[data-panel="2"]:not(.hidden)')
    assert page.inner_text("#aName") == "Contoso Demo App"
    assert "{11111111-2222-3333-4444-555555555555}" in page.inner_text("#aDetails")
    page.click('[data-panel="2"] [data-goto="3"]')
    page.wait_for_selector("#previewTabs .tab")
    assert page.input_value('[name="install_command"]').endswith("-File .\\Install.ps1")
    assert page.input_value('[name="install_args"]') == "/qn /norestart"
    assert page.input_value('[name="install_timeout"]') == "30"
    page.click('[data-tab="detection"]')
    assert "active" in page.get_attribute('#detSeg [data-det="msi"]', "class")
    page.click('[data-panel="3"] [data-goto="4"]')
    page.wait_for_selector(".check-item")
    assert page.inner_text("#cFail") == "0"
    page.click("#btnToBuild")
    page.wait_for_selector("#buildDone:not(.hidden)", timeout=30000)
    assert "listo para Intune" in page.inner_text("#doneTitle")
    assert page.locator("#verifyList .st.fail").count() == 0
    with page.expect_download() as d:
        page.click("#dlBundle")
    z = zipfile.ZipFile(d.value.path())
    assert "sample.intunewin" in z.namelist()


def test_errors_block_then_fix(page, fixtures):
    page.set_input_files("#fileInput", str(fixtures / "plain.exe"))
    page.wait_for_selector('[data-panel="2"]:not(.hidden)')
    page.click('[data-panel="2"] [data-goto="3"]')
    page.wait_for_selector("#previewTabs .tab")
    # Sin editor: la validación del formulario no deja avanzar
    page.click('[data-panel="3"] [data-goto="4"]')
    assert visible_panel(page) == "3"
    assert "invalid" in page.get_attribute('[name="publisher"]', "class")
    page.fill('[name="publisher"]', "Fabrikam")
    page.fill('[name="version"]', "1.0.0")
    page.click('[data-panel="3"] [data-goto="4"]')
    page.wait_for_selector(".check-item")
    assert page.inner_text("#cFail") == "0"
    assert int(page.inner_text("#cWarn")) >= 1
    # Filtro de avisos
    page.click('.count.warn')
    assert page.locator(".check-item:not(.warn)").count() == 0
    page.click("#btnShowAll")
    page.click("#btnToBuild")
    page.wait_for_selector("#buildDone:not(.hidden)", timeout=30000)


def test_blocking_errors_disable_build(page, fixtures):
    page.set_input_files("#fileInput", str(fixtures / "sample.msi"))
    page.wait_for_selector('[data-panel="2"]:not(.hidden)')
    page.click('[data-panel="2"] [data-goto="3"]')
    page.click('[data-tab="detection"]')
    page.fill('[name="det.product_code"]', "no-es-un-guid")
    page.click('[data-panel="3"] [data-goto="4"]')
    page.wait_for_selector(".check-item.fail")
    assert page.is_disabled("#btnToBuild")
    assert "error" in page.inner_text("#scoreLabel")


def test_wrapper_toggle_and_preview(page, fixtures):
    page.set_input_files("#fileInput", str(fixtures / "nsis_setup.exe"))
    page.wait_for_selector('[data-panel="2"]:not(.hidden)')
    page.click('[data-panel="2"] [data-goto="3"]')
    page.click('[data-tab="program"]')
    assert "Install.ps1" in page.input_value('[name="install_command"]')
    assert "NSIS" in page.inner_text("#fwHint")
    page.click('label.switch-row:has([name="use_wrapper"])')
    page.wait_for_function("!document.querySelector('[name=install_command]').value.includes('Install.ps1')")
    assert page.input_value('[name="install_command"]') == '"nsis_setup.exe" /S'
    # La vista previa se actualiza al editar
    page.click('[data-tab="general"]')
    page.fill('[name="display_name"]', "Nombre Cambiado")
    page.click('#previewTabs .tab:has-text("Upload-ToIntune.ps1")')
    page.wait_for_function("document.querySelector('#previewCode').textContent.includes('Nombre Cambiado')")
    # Cambiar tipo de detección a fichero
    page.click('[data-tab="detection"]')
    page.click('#detSeg [data-det="file"]')
    assert page.is_visible('[name="det.path"]')
    page.fill('[name="det.path"]', "C:\\Program Files\\Fab")
    page.fill('[name="det.file_or_folder"]', "fab.exe")
    page.click('#previewTabs .tab:has-text("win32LobApp.json")')
    page.wait_for_function("document.querySelector('#previewCode').textContent.includes('win32LobAppFileSystemRule')")


def test_multiple_files_and_setup_switch(page, fixtures, tmp_path):
    readme = tmp_path / "leeme.txt"
    readme.write_text("x")
    page.set_input_files("#fileInput", [str(fixtures / "sample.msi"), str(fixtures / "nsis_setup.exe"), str(readme)])
    page.wait_for_selector('[data-panel="2"]:not(.hidden)')
    assert page.locator(".file-row").count() == 3
    # Con un *setup*.exe junto al MSI se elige el bootstrapper
    assert page.inner_text(".file-row.selected .fname") == "nsis_setup.exe"
    page.click('.file-row[data-path="sample.msi"]')
    page.wait_for_function("document.querySelector('#aName').textContent === 'Contoso Demo App'")
    page.click('.file-row[data-path="leeme.txt"] .rm')
    page.wait_for_function("document.querySelectorAll('.file-row').length === 2")


def test_zip_upload(page, tmp_path, fixtures):
    z = tmp_path / "paquete.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.write(fixtures / "sample.msi", "App/sample.msi")
        zf.writestr("App/datos/config.xml", "<a/>")
    page.set_input_files("#fileInput", str(z))
    page.wait_for_selector('[data-panel="2"]:not(.hidden)')
    paths = page.eval_on_selector_all(".file-row", "els => els.map(e => e.dataset.path)")
    assert sorted(paths) == ["datos/config.xml", "sample.msi"]


def test_non_installer_shows_error(page, tmp_path):
    f = tmp_path / "foto.txt"
    f.write_text("hola")
    page.set_input_files("#fileInput", str(f))
    page.wait_for_selector(".toast.error")
    assert visible_panel(page) == "1"


def test_history_reopen_and_delete(page, fixtures):
    page.set_input_files("#fileInput", str(fixtures / "sample.msi"))
    page.wait_for_selector('[data-panel="2"]:not(.hidden)')
    page.reload()
    page.click("#btnHistory")
    page.wait_for_selector(".h-item")
    page.locator(".h-item").first.click()
    page.wait_for_selector('[data-panel="2"]:not(.hidden)')
    assert page.inner_text("#aName") == "Contoso Demo App"
    page.click("#btnHistory")
    page.wait_for_selector(".h-item")
    before = page.locator(".h-item").count()
    page.once("dialog", lambda d: d.accept())
    page.locator(".h-item [data-del]").first.click()
    page.wait_for_function(f"document.querySelectorAll('.h-item').length === {before - 1}")


def test_theme_toggle_persists(page):
    page.click("#btnTheme")
    theme = page.evaluate("document.documentElement.dataset.theme")
    page.reload()
    assert page.evaluate("document.documentElement.dataset.theme") == theme


def test_mobile_layout(browser, server, fixtures):
    ctx = browser.new_context(viewport={"width": 390, "height": 844})
    pg = ctx.new_page()
    pg.goto(server)
    assert pg.evaluate("document.documentElement.scrollWidth") <= 390
    pg.set_input_files("#fileInput", str(fixtures / "sample.msi"))
    pg.wait_for_selector('[data-panel="2"]:not(.hidden)')
    assert pg.evaluate("document.documentElement.scrollWidth") <= 390
    pg.click('[data-panel="2"] [data-goto="3"]')
    pg.wait_for_selector("#previewTabs .tab")
    assert pg.evaluate("document.documentElement.scrollWidth") <= 390
    ctx.close()


def test_hostile_names_are_escaped_in_ui(page, tmp_path):
    """Un nombre de producto con HTML no debe inyectarse en la página (XSS)."""
    f = tmp_path / "<img src=x onerror=alert(1)>.ps1"
    f.write_text("Write-Output 1")
    dialogs = []
    page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    page.set_input_files("#fileInput", str(f))
    page.wait_for_selector('[data-panel="2"]:not(.hidden)')
    page.click('[data-panel="2"] [data-goto="3"]')
    page.wait_for_selector("#previewTabs .tab")
    page.wait_for_timeout(300)
    assert not dialogs
    assert page.locator("img[src=x]").count() == 0


def test_verdict_and_portal_values(page, fixtures):
    page.set_input_files("#fileInput", str(fixtures / "plain.exe"))
    page.wait_for_selector("#verdict2 .v-title")
    assert page.get_attribute("#verdict2 .v-title", "data-verdict") == "no_apto"
    assert "Editor" in page.inner_text("#verdict2")
    page.click("#btnHistory")  # cerrar/abrir no debe romper nada
    page.click("#btnCloseDrawer")
    page.goto(page.url)
    page.set_input_files("#fileInput", str(fixtures / "sample.msi"))
    page.wait_for_selector("#verdict2 .v-title")
    assert page.get_attribute("#verdict2 .v-title", "data-verdict") == "apto"
    assert "Se puede subir a Intune" in page.inner_text("#verdict2")
    page.click('[data-panel="2"] [data-goto="3"]')
    page.click('[data-panel="3"] [data-goto="4"]')
    page.wait_for_selector("#verdict4 .v-title")
    page.click("#btnToBuild")
    page.wait_for_selector("#buildDone:not(.hidden)", timeout=30000)
    portal = page.inner_text("#portalValues")
    for expected in ("sample.intunewin", "Contoso Demo App", "Contoso Ltd",
                     "Install.ps1", "{11111111-2222-3333-4444-555555555555}", "Tiempo de instalación necesario",
                     "Sistema", "Comportamiento de reinicio del dispositivo"):
        assert expected in portal, expected


def test_desktop_mode_uses_native_dialogs(browser, server, fixtures):
    """Simula la ventana de pywebview: las descargas deben ir al diálogo nativo."""
    ctx = browser.new_context(viewport={"width": 1400, "height": 950})
    ctx.add_init_script("""
      window.__calls = [];
      window.pywebview = { api: {
        save_file: async (job, name) => { window.__calls.push(['save', job, name]); return {ok: true, path: 'C:\\\\Users\\\\x\\\\Downloads\\\\' + name}; },
        open_folder: async (job) => { window.__calls.push(['open', job]); return {ok: true}; },
      }};
    """)
    pg = ctx.new_page()
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto(server)
    assert "desktop" in pg.get_attribute("body", "class")
    pg.set_input_files("#fileInput", str(fixtures / "sample.msi"))
    pg.wait_for_selector('[data-panel="2"]:not(.hidden)')
    assert not pg.is_visible("#btnOpenFolder")  # todavía no hay paquete
    pg.click('[data-panel="2"] [data-goto="3"]')
    pg.click('[data-panel="3"] [data-goto="4"]')
    pg.wait_for_selector(".check-item")
    pg.click("#btnToBuild")
    pg.wait_for_selector("#buildDone:not(.hidden)", timeout=30000)
    assert pg.is_visible("#btnOpenFolder")
    pg.click("#dlIntunewin")
    pg.wait_for_selector(".toast.ok:has-text('Guardado en')")
    pg.click("#dlBundle")
    pg.click(".out-file:has-text('README.md')")
    pg.click("#btnOpenFolder")
    pg.wait_for_function("window.__calls.length === 4")
    calls = pg.evaluate("window.__calls")
    job = calls[0][1]
    assert calls == [["save", job, "sample.intunewin"], ["save", job, "bundle"],
                     ["save", job, "README.md"], ["open", job]]
    assert not errors, errors
    ctx.close()


def test_browser_mode_has_no_desktop_buttons(page, fixtures):
    assert "desktop" not in (page.get_attribute("body", "class") or "")


def test_burn_bundle_extraction_flow(page, fixtures):
    page.set_input_files("#fileInput", str(fixtures / "burn_bundle.exe"))
    page.wait_for_selector("#burnCard .burn-card")
    card = page.inner_text("#burnCard")
    assert "asistente propio" in card and "ContosoInstaller" in card
    assert page.locator('#burnCard .burn-row.off[data-pkg="OnlineExtra"]').count() == 1   # no extraíble
    verdict = page.inner_text("#verdict2")
    assert "asistente" in verdict.lower()                         # el aviso clave siempre visible
    assert "Contoso Suite 5" == page.inner_text("#aName")          # datos tomados del manifiesto
    assert "Contoso Software GmbH" in page.inner_text("#aPublisher")
    page.click("#btnExtractBurn")
    page.wait_for_selector("#burnCard :text('Instalador interno extraído')")
    assert page.inner_text("#aType").startswith("WINDOWS INSTALLER") or "MSI" in page.inner_text("#aType")
    paths = page.eval_on_selector_all(".file-row", "els => els.map(e => e.dataset.path)")
    assert sorted(paths) == ["ContosoInstaller.msi", "cab1.cab"]
    assert "MbaPrereq" in page.inner_text("#burnCard")
    page.click('[data-panel="2"] [data-goto="3"]')
    page.click('[data-tab="program"]')
    assert 'INSTALLFOLDER="C:\\Program Files\\Contoso\\Suite 5"' in page.input_value('[name="install_args"]')
    page.click('[data-panel="3"] [data-goto="4"]')
    page.wait_for_selector(".check-item")
    page.click("#btnToBuild")
    page.wait_for_selector("#buildDone:not(.hidden)", timeout=30000)
    assert page.locator("#verifyList .st.fail").count() == 0


def test_real_install_test_card(page, fixtures, tmp_path):
    import json
    page.set_input_files("#fileInput", str(fixtures / "sample.msi"))
    page.wait_for_selector('[data-panel="2"]:not(.hidden)')
    page.click('[data-panel="2"] [data-goto="3"]')
    page.click('[data-panel="3"] [data-goto="4"]')
    page.wait_for_selector(".check-item")
    page.click("#btnToBuild")
    page.wait_for_selector("#buildDone:not(.hidden)", timeout=30000)
    assert page.is_visible("#testCard")
    assert "Start-SandboxTest.cmd" in page.inner_text("#testBody")       # este equipo no tiene Sandbox
    result = {"App": "Contoso Demo App", "Status": "failed", "RunAs": "System", "TimeoutMinutes": 35,
              "Steps": [{"Name": "Descifrar y verificar el .intunewin", "Ok": True, "Detail": "ok", "Seconds": 2},
                        {"Name": "Instalación", "Ok": False, "Detail": "no terminó en 35 min", "Seconds": 2100}],
              "Verdict": "Falló: Instalación", "Hint": "El instalador se quedó esperando.",
              "Processes": ["setup.exe (PID 42): setup.exe /quiet"]}
    f = tmp_path / "sandbox-result.json"
    f.write_text(json.dumps(result), encoding="utf-8-sig")
    page.set_input_files("#testImport", str(f))
    page.wait_for_selector("#testCard.fail")
    body = page.inner_text("#testBody")
    assert "Falló: Instalación" in body and "setup.exe (PID 42)" in body and "no terminó en 35 min" in body
    assert "como SYSTEM" in page.inner_text("#testMeta") and "límite 35 min" in page.inner_text("#testMeta")


def test_upload_network_failure_explains_what_happened(page, fixtures):
    """Subida cortada con la app viva: el mensaje apunta a antivirus/proxy/VPN y al registro."""
    page.route("**/api/jobs", lambda route: route.abort("connectionreset") if route.request.method == "POST" else route.continue_())
    page.set_input_files("#fileInput", str(fixtures / "sample.msi"))
    page.wait_for_selector(".toast.error")
    msg = page.inner_text(".toast.error")
    assert "sigue activa" in msg and "antivirus" in msg and "intune-packager.log" in msg
    assert "Error de red durante la subida" not in msg


def test_upload_when_app_is_gone_says_so(page, fixtures):
    page.route("**/api/**", lambda route: route.abort("connectionrefused"))
    page.set_input_files("#fileInput", str(fixtures / "sample.msi"))
    page.wait_for_selector(".toast.error")
    assert "se cerró" in page.inner_text(".toast.error") and "vuelve a abrirla" in page.inner_text(".toast.error")


def test_page_sends_heartbeats(page, server):
    import time

    import httpx
    seen = []
    page.on("request", lambda r: "/api/heartbeat" in r.url and seen.append(time.time()))
    page.reload()
    page.wait_for_timeout(6500)
    assert len(seen) >= 2, "la página debe enviar señales de vida cada pocos segundos"
    assert httpx.post(server + "/api/heartbeat").json() == {"ok": True}
