"""Modo escritorio: API nativa (con una ventana simulada), arranque y funcionamiento sin Internet."""
import os
import re
import subprocess
import sys
import time
import types
from pathlib import Path

import httpx
import pytest

from tests.conftest import upload

ROOT = Path(__file__).resolve().parent.parent


class FakeWindow:
    def __init__(self, answer):
        self.answer = answer
        self.calls = []

    def create_file_dialog(self, dialog, directory="", save_filename=""):
        self.calls.append((dialog, directory, save_filename))
        return self.answer


@pytest.fixture
def fake_webview(monkeypatch):
    mod = types.SimpleNamespace(SAVE_DIALOG=30, FileDialog=types.SimpleNamespace(SAVE=30))
    monkeypatch.setitem(sys.modules, "webview", mod)
    return mod


@pytest.fixture
def built_job(client, fixtures):
    job = upload(client, ("sample.msi", fixtures / "sample.msi")).json()
    assert client.post(f"/api/jobs/{job['id']}/build", json=job["config"]).status_code == 200
    return job["id"]


def make_api(answer):
    import importlib

    import app.desktop
    importlib.reload(app.desktop)
    api = app.desktop.DesktopApi()
    api._bind(FakeWindow(answer))
    return api


def test_save_file_with_native_dialog(fake_webview, built_job, tmp_path):
    target = tmp_path / "guardado" / "paquete.intunewin"
    target.parent.mkdir()
    api = make_api(str(target))
    r = api.save_file(built_job, "sample.intunewin")
    assert r == {"ok": True, "path": str(target)}
    assert target.stat().st_size > 0
    assert api._window.calls[0][2] == "sample.intunewin"     # nombre sugerido en el diálogo


def test_save_bundle_and_tuple_answer(fake_webview, built_job, tmp_path):
    target = tmp_path / "todo.zip"
    api = make_api((str(target),))                             # algunas versiones devuelven tupla
    assert api.save_file(built_job, "bundle")["ok"]
    assert target.read_bytes()[:2] == b"PK"


def test_save_cancelled(fake_webview, built_job):
    for answer in (None, (), ""):
        assert make_api(answer).save_file(built_job, "sample.intunewin") == {"ok": False, "cancelled": True}


def test_save_rejects_bad_input(fake_webview, built_job, tmp_path):
    api = make_api(str(tmp_path / "x"))
    assert not api.save_file("../../etc", "bundle")["ok"]
    assert not api.save_file(built_job, "../../job.json")["ok"]
    assert not api.save_file(built_job, "no-existe.txt")["ok"]
    assert api._window.calls == []                             # ni siquiera se abre el diálogo


def test_save_reports_write_errors(fake_webview, built_job, tmp_path):
    api = make_api(str(tmp_path / "no" / "existe" / "x.zip"))
    r = api.save_file(built_job, "bundle")
    assert r["ok"] is False and "No se pudo guardar" in r["error"]


def test_open_folder(monkeypatch, built_job):
    api = make_api(None)
    import app.desktop
    opened = []
    monkeypatch.setattr(app.desktop, "open_path", opened.append)
    assert api.open_folder(built_job)["ok"]
    assert opened[0].name == "output"
    assert not api.open_folder("zzzzzzzzzzzz")["ok"]


def test_api_exposes_no_private_members():
    """pywebview expone a JavaScript todo atributo público: la ventana debe quedar oculta."""
    api = make_api(None)
    public = {n for n in dir(api) if not n.startswith("_")}
    assert public == {"save_file", "open_folder", "open_data_folder", "info"}


def test_interface_has_no_external_requests():
    """La app debe funcionar sin Internet (VPN/proxy): ningún recurso externo."""
    pattern = re.compile(r"""(?:src|href)\s*=\s*["']https?://|url\(\s*["']?https?://|@import\s+["']?https?://|fetch\(\s*["']https?://""", re.I)
    for f in ("index.html", "app.css", "app.js"):
        text = (ROOT / "app" / "static" / f).read_text(encoding="utf-8")
        assert not pattern.search(text), f"{f} carga recursos externos: {pattern.search(text).group(0)}"
    for font in ("Inter-latin.woff2", "Inter-latin-ext.woff2", "JetBrainsMono-latin.woff2"):
        assert (ROOT / "app" / "static" / "fonts" / font).read_bytes()[:4] == b"wOF2"


def test_fonts_are_served(client):
    r = client.get("/fonts/Inter-latin.woff2")
    assert r.status_code == 200 and r.content[:4] == b"wOF2"


def test_server_mode_starts(tmp_path):
    import os
    import socket
    with socket.socket() as sk:                    # puerto libre distinto en cada ejecución
        sk.bind(("127.0.0.1", 0))
        port = sk.getsockname()[1]
    # Heredar el entorno: en Windows, sin SYSTEMROOT los sockets fallan (WinError 10106)
    env = {**os.environ, "INTUNE_PACKAGER_DATA": str(tmp_path / "data"), "LOCALAPPDATA": str(tmp_path / "home")}
    p = subprocess.Popen([sys.executable, str(ROOT / "run.py"), "--server", "--port", str(port)],
                         cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(100):
            try:
                r = httpx.get(f"http://127.0.0.1:{port}/api/system", timeout=1)
                break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            pytest.fail("el servidor no arrancó: " + (p.stdout.read() if p.poll() is not None else ""))
        assert r.json()["version"]
        assert "Intune Packager" in httpx.get(f"http://127.0.0.1:{port}/").text
        log = (tmp_path / "home" / "IntunePackager" / "intune-packager.log").read_text(encoding="utf-8")
        assert f"Servidor interno en http://127.0.0.1:{port}" in log
        assert "[tiempo] Servidor interno listo" in log and "[entorno] python" in log
    finally:
        p.terminate()
        p.wait(10)


def test_free_port_skips_busy_port():
    import socket
    sys.path.insert(0, str(ROOT))
    import run
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        busy = s.getsockname()[1]
        assert run.free_port("127.0.0.1", busy) != busy
    assert run.free_port("127.0.0.1", 0) > 0


# ------------------------------------------------------------------ carpeta de datos de WebView2
def test_storage_dir_is_unique_per_run():
    import app.desktop as d
    a, b = d.new_storage_dir(), d.new_storage_dir()
    assert a != b and a.name.startswith(d.STORAGE_PREFIX) and a.parent == b.parent


def test_cleanup_only_removes_our_old_folders(tmp_path, monkeypatch):
    import app.desktop as d
    monkeypatch.setattr("tempfile.gettempdir", lambda: str(tmp_path))
    old = tmp_path / f"{d.STORAGE_PREFIX}1-aaaa"
    fresh = tmp_path / f"{d.STORAGE_PREFIX}2-bbbb"
    foreign = tmp_path / "otra-app-vieja"
    for p in (old, fresh, foreign):
        p.mkdir()
        (p / "x.txt").write_text("x")
    long_ago = time.time() - 48 * 3600
    for p in (old, foreign):
        os.utime(p, (long_ago, long_ago))
    assert d.cleanup_stale_storage(max_age_hours=12) == 1
    assert not old.exists() and fresh.exists() and foreign.exists()   # lo ajeno y lo reciente no se toca


def test_window_goes_to_browser_only_if_user_chooses(monkeypatch):
    """WebView2 roto: la app PREGUNTA; solo si el usuario elige el navegador se devuelve False."""
    import threading

    import app.desktop as d

    class Events:
        def __init__(self):
            self.handlers = []

        def __iadd__(self, fn):
            self.handlers.append(fn)
            return self

    class FakeWindow:
        def __init__(self):
            self.events = types.SimpleNamespace(loaded=Events(), closed=Events())
            self.destroyed = threading.Event()

        def destroy(self):
            self.destroyed.set()

    win = FakeWindow()
    settings = {}
    fake = types.SimpleNamespace(settings=settings, create_window=lambda *a, **k: win,
                                 start=lambda **k: win.destroyed.wait(10))
    monkeypatch.setitem(sys.modules, "webview", fake)
    answers = iter([False])                       # el usuario responde «No» (abrir el navegador)
    assert d.run_window("http://127.0.0.1:1/", ask_after=0.2, ask=lambda: next(answers)) is False
    assert win.destroyed.is_set()


def test_window_ok_when_interface_loads(monkeypatch):
    import threading

    import app.desktop as d

    class Events:
        def __init__(self):
            self.handlers = []

        def __iadd__(self, fn):
            self.handlers.append(fn)
            return self

    class FakeWindow:
        def __init__(self):
            self.events = types.SimpleNamespace(loaded=Events(), closed=Events())

        def destroy(self):
            raise AssertionError("no debe cerrarse si cargó")

    win = FakeWindow()

    def start(**kwargs):
        assert kwargs["private_mode"] is True and kwargs["storage_path"].startswith(
            str(__import__("tempfile").gettempdir()))
        for fn in win.events.loaded.handlers:
            fn()
        threading.Event().wait(0.3)          # la ventana sigue abierta un rato

    fake = types.SimpleNamespace(settings={}, create_window=lambda *a, **k: win, start=start)
    monkeypatch.setitem(sys.modules, "webview", fake)
    asked = []
    assert d.run_window("http://127.0.0.1:1/", ask_after=5, ask=lambda: asked.append(1) or False) is True
    assert not asked                               # cargó a tiempo: no se pregunta nada


def test_diagnostics_do_not_crash_and_report_phases(caplog):
    import logging

    from app import diagnostics
    with caplog.at_level(logging.INFO, logger="intune_packager"):
        diagnostics.mark_start()
        diagnostics.phase("prueba")
        diagnostics.log_environment()
    assert "[tiempo] prueba:" in caplog.text and "[entorno] python" in caplog.text
    assert diagnostics.since_start() >= 0


def test_settings_roundtrip(client):
    assert client.get("/api/settings").json() == {}
    assert client.put("/api/settings", json={"theme": "light", "otra": "cosa"}).json() == {"theme": "light"}
    assert client.get("/api/settings").json() == {"theme": "light"}
    assert client.put("/api/settings", json={"theme": "rojo"}).json() == {"theme": "light"}   # valor inválido ignorado


@pytest.mark.skipif(os.name != "nt", reason="registro y API de Windows")
def test_windows_environment_facts_complete():
    """Todos los datos del entorno deben poder leerse en Windows (ninguno con «(error: …)»)."""
    from app import diagnostics
    facts = diagnostics.environment_facts()
    for key in ("elevado", "usuario", "proxy", "windows", "modo"):
        assert key in facts, key
    errors = {k: v for k, v in facts.items() if isinstance(v, str) and v.startswith("(error")}
    assert not errors, errors
    assert "build" in facts["windows"]
    age = diagnostics._filetime_age()
    assert age is not None and 0 <= age < 3600, age        # la llamada a la API de Windows funciona
    assert "proceso_s" in diagnostics.mark_start()


def test_one_failing_fact_does_not_hide_the_others():
    from app import diagnostics
    facts = {}
    diagnostics._safe(facts, "malo", lambda: 1 / 0)
    diagnostics._safe(facts, "bueno", lambda: "ok")
    assert facts["bueno"] == "ok" and "ZeroDivisionError" in facts["malo"]


def test_filetime_conversion():
    from app import diagnostics
    now = 1_800_000_000.0                              # un instante cualquiera (epoch Unix)
    started = now - 42.5
    ticks = int((started + 11644473600) * 1e7)         # el mismo instante expresado como FILETIME
    assert abs(diagnostics._filetime_to_age(ticks, now) - 42.5) < 1e-3
    assert diagnostics._filetime_to_age(ticks, started - 10) == 0.0     # nunca negativo


def test_onefile_vs_folder_detection(monkeypatch, tmp_path):
    """En la versión en carpeta _MEIPASS cuelga de la carpeta del exe: no debe contarse como extracción."""
    from app import diagnostics
    exe_dir = tmp_path / "IntunePackager"
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe_dir / "IntunePackager.exe"))
    monkeypatch.setattr(sys, "_MEIPASS", str(exe_dir / "_internal"), raising=False)
    assert diagnostics.is_onefile() is False
    assert "extraccion_s" not in diagnostics.mark_start()
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path / "Temp" / "_MEI12345"), raising=False)
    assert diagnostics.is_onefile() is True
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    assert diagnostics.is_onefile() is False


def _fake_webview(monkeypatch, win, start):
    import app.desktop  # noqa: F401
    fake = types.SimpleNamespace(settings={}, create_window=lambda *a, **k: win, start=start)
    monkeypatch.setitem(sys.modules, "webview", fake)


class _Events:
    def __init__(self):
        self.handlers = []

    def __iadd__(self, fn):
        self.handlers.append(fn)
        return self


class _Win:
    def __init__(self):
        import threading
        self.events = types.SimpleNamespace(loaded=_Events(), closed=_Events())
        self.destroyed = threading.Event()

    def destroy(self):
        self.destroyed.set()
        for fn in self.events.closed.handlers:
            fn()


def test_slow_window_keeps_waiting_and_never_switches_by_itself(monkeypatch):
    """Equipo lento: pregunta varias veces, el usuario dice «seguir esperando» y al final la ventana carga."""
    import threading

    import app.desktop as d
    win = _Win()
    questions = []

    def start(**kwargs):
        threading.Event().wait(1.0)                # la ventana tarda mucho en cargar...
        for fn in win.events.loaded.handlers:
            fn()                                   # ...pero acaba cargando
        threading.Event().wait(0.2)

    _fake_webview(monkeypatch, win, start)

    def ask():
        questions.append(1)
        return True                                # «Sí, seguir esperando»

    assert d.run_window("http://127.0.0.1:1/", ask_after=0.2, ask_every=0.2, ask=ask) is True
    assert len(questions) >= 2 and not win.destroyed.is_set()


def test_answer_is_ignored_if_window_loaded_while_dialog_was_open(monkeypatch):
    import threading

    import app.desktop as d
    win = _Win()
    done = threading.Event()

    def start(**kwargs):
        done.wait(5)

    _fake_webview(monkeypatch, win, start)

    def ask():
        for fn in win.events.loaded.handlers:
            fn()                                   # la ventana carga mientras el mensaje sigue abierto
        threading.Timer(0.2, done.set).start()
        return False                               # el usuario pulsa «No» tarde

    assert d.run_window("http://127.0.0.1:1/", ask_after=0.1, ask=ask) is True
    assert not win.destroyed.is_set()


def test_heartbeat_and_idle_shutdown_logic():
    """El servidor solo se apaga cuando la pestaña lleva un rato sin dar señales de vida."""
    sys.path.insert(0, str(ROOT))
    import run

    class T:
        def is_alive(self):
            return True

    clock = {"t": 0.0}
    hb = {"last": None}

    def now():
        return clock["t"]

    def sleep(_):
        clock["t"] += 1
        if 20 <= clock["t"] <= 100 and clock["t"] % 10 == 0:
            hb["last"] = now()                     # la pestaña abierta da señales de vida cada 10 s hasta t=100
    why = run.serve_until_idle(T(), hb, now=now, sleep=sleep, idle_after_close=60, never_opened=500)
    assert why == "pestaña cerrada"
    assert 160 <= clock["t"] <= 162                # se cierra 60 s después de la última señal, no antes

    clock["t"], hb["last"] = 0.0, None
    assert run.serve_until_idle(T(), hb, now=now, sleep=lambda _: clock.__setitem__("t", clock["t"] + 1),
                                idle_after_close=60, never_opened=50) == "sin pestaña"

    class Dead:
        def is_alive(self):
            return False
    assert run.serve_until_idle(Dead(), {"last": None}) == "servidor detenido"


def test_closing_the_info_message_does_not_stop_the_server():
    """Regresión: cerrar el mensaje del navegador apagaba el servidor y la subida daba «error de red»."""
    src = (ROOT / "run.py").read_text(encoding="utf-8")
    body = src[src.index("def browser_fallback"):src.index('if __name__ == "__main__"')]
    assert "target=desktop.message_box" in body and "threading.Thread" in body    # no bloquea el hilo principal
    assert "should_exit" not in body


def test_heartbeat_endpoint(client):
    import app.main as m
    before = m.HEARTBEAT["count"]
    assert client.post("/api/heartbeat").json() == {"ok": True}
    assert m.HEARTBEAT["count"] == before + 1 and m.HEARTBEAT["last"] is not None
