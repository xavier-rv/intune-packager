"""Arranca Intune Packager.

    IntunePackager.exe                 ventana de escritorio (por defecto)
    IntunePackager.exe --browser       en el navegador
    IntunePackager.exe --server        solo el servidor, sin interfaz (pruebas/automatización)

También funciona con `python run.py ...`. Registro de diagnóstico en
%LOCALAPPDATA%\\IntunePackager\\intune-packager.log
"""
import argparse
import logging
import os
import socket
import sys
import threading
import time
import traceback
import webbrowser
from pathlib import Path

FROZEN = getattr(sys, "frozen", False)
APP_HOME = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "IntunePackager"

if FROZEN and "INTUNE_PACKAGER_DATA" not in os.environ:
    # En el .exe los datos no pueden ir junto al código (se extrae a una carpeta temporal)
    os.environ["INTUNE_PACKAGER_DATA"] = str(APP_HOME / "data")

LOG_FILE = APP_HOME / "intune-packager.log"
log = logging.getLogger("intune_packager")


def setup_logging() -> None:
    APP_HOME.mkdir(parents=True, exist_ok=True)
    try:  # registro acotado: si supera 2 MB se reinicia
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > 2 * 1024 * 1024:
            LOG_FILE.unlink()
    except OSError:
        pass
    handlers = [logging.FileHandler(LOG_FILE, encoding="utf-8")]
    if sys.stderr is not None:
        handlers.append(logging.StreamHandler())
    logging.basicConfig(level=logging.INFO, handlers=handlers,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # El .exe de ventana no tiene consola: stdout/stderr son None y uvicorn fallaría al escribir
    if sys.stdout is None or sys.stderr is None:
        stream = open(LOG_FILE, "a", encoding="utf-8", buffering=1)  # noqa: SIM115
        sys.stdout = sys.stdout or stream
        sys.stderr = sys.stderr or stream


def free_port(host: str, preferred: int) -> int:
    candidates = list(range(preferred, preferred + 20)) if preferred else []
    for port in candidates + [0]:
        with socket.socket() as s:
            try:
                s.bind((host, port))
                return s.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError("No hay puertos libres")


def start_server(host: str, port: int):
    import uvicorn

    from app.main import app

    config = uvicorn.Config(app, host=host, port=port, log_level="warning", log_config=None)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, name="uvicorn", daemon=True)
    thread.start()
    deadline = time.time() + 20
    while not server.started:
        if not thread.is_alive() or time.time() > deadline:
            raise RuntimeError(f"El servidor interno no arrancó en {host}:{port}")
        time.sleep(0.05)
    log.info("Servidor interno en http://%s:%s (datos: %s)", host, port, os.environ.get("INTUNE_PACKAGER_DATA"))
    return server, thread


def main() -> None:
    ap = argparse.ArgumentParser(description="Intune Packager")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=0, help="0 = puerto libre automático")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--browser", action="store_true", help="abrir en el navegador en vez de en ventana")
    mode.add_argument("--server", "--no-browser", dest="server", action="store_true", help="solo servidor")
    args = ap.parse_args()

    setup_logging()
    log.info("Intune Packager %s (frozen=%s, python=%s)", "1.2.1", FROZEN, sys.version.split()[0])
    port = free_port(args.host, args.port or (8765 if args.browser or args.server else 0))
    server, thread = start_server(args.host, port)
    url = f"http://{args.host}:{port}/"

    from app import desktop

    if args.server:
        print(f"Intune Packager sirviendo en {url}  (Ctrl+C para salir)", flush=True)
        try:
            while thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
    elif not args.browser and desktop.webview_available():
        try:
            desktop.run_window(url, APP_HOME / "webview")
        except Exception:
            log.exception("No se pudo abrir la ventana; se usa el navegador")
            browser_fallback(url, desktop)
    else:
        browser_fallback(url, desktop)

    server.should_exit = True
    thread.join(timeout=5)
    log.info("Cerrado")


def browser_fallback(url: str, desktop) -> None:
    webbrowser.open(url)
    if FROZEN and os.name == "nt":
        desktop.message_box(
            "Intune Packager",
            "Intune Packager se ha abierto en el navegador:\n\n" + url +
            "\n\n(No se encontró Microsoft Edge WebView2 para mostrarlo en ventana propia.)\n\n"
            "Pulsa Aceptar para cerrar la aplicación.")
    else:
        print(f"Intune Packager abierto en {url}  (Ctrl+C para salir)", flush=True)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        try:
            log.exception("Error fatal")
        except Exception:
            pass
        detail = "".join(traceback.format_exception_only(type(exc), exc)).strip()
        if FROZEN and os.name == "nt":
            from app.desktop import message_box
            message_box("Intune Packager - error",
                        f"No se ha podido iniciar la aplicación:\n\n{detail}\n\nRegistro: {LOG_FILE}", error=True)
        raise
