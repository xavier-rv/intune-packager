"""Modo aplicación de escritorio: ventana nativa (Edge WebView2) en lugar del navegador.

La interfaz sigue siendo la misma página, servida solo en 127.0.0.1 dentro del proceso.
Desde JavaScript se accede a funciones nativas con `window.pywebview.api.*`.
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path

from .jobs import Job, JobError

log = logging.getLogger("intune_packager")


class DesktopApi:
    """Métodos expuestos a la interfaz. Los atributos con '_' no se exponen."""

    def __init__(self):
        self._window = None

    def _bind(self, window) -> None:
        self._window = window

    # ------------------------------------------------------------------ ficheros
    def save_file(self, job_id: str, name: str) -> dict:
        """Abre el diálogo «Guardar como» de Windows y copia el fichero generado."""
        try:
            src = Job(job_id).output_file(name)
        except JobError as exc:
            return {"ok": False, "error": str(exc)}
        target = self._ask_save_path(src.name)
        if not target:
            return {"ok": False, "cancelled": True}
        try:
            shutil.copyfile(src, target)
        except OSError as exc:
            log.exception("No se pudo guardar %s", target)
            return {"ok": False, "error": f"No se pudo guardar: {exc}"}
        log.info("Guardado %s", target)
        return {"ok": True, "path": str(target)}

    def open_folder(self, job_id: str) -> dict:
        """Abre en el Explorador la carpeta con el paquete generado."""
        try:
            job = Job(job_id)
        except JobError as exc:
            return {"ok": False, "error": str(exc)}
        folder = job.output if job.output.is_dir() else job.dir
        open_path(folder)
        return {"ok": True, "path": str(folder)}

    def open_data_folder(self) -> dict:
        from . import jobs
        jobs.DATA_DIR.mkdir(parents=True, exist_ok=True)
        open_path(jobs.DATA_DIR)
        return {"ok": True, "path": str(jobs.DATA_DIR)}

    def info(self) -> dict:
        return {"desktop": True, "platform": sys.platform}

    # ------------------------------------------------------------------ interno
    def _ask_save_path(self, filename: str) -> Path | None:
        import webview
        dialog = getattr(getattr(webview, "FileDialog", None), "SAVE", None) or webview.SAVE_DIALOG
        downloads = Path.home() / "Downloads"
        result = self._window.create_file_dialog(
            dialog, directory=str(downloads if downloads.is_dir() else Path.home()), save_filename=filename)
        if not result:
            return None
        if isinstance(result, (list, tuple)):
            result = result[0] if result else None
        return Path(result) if result else None


def open_path(path: Path) -> None:
    if os.name == "nt":
        os.startfile(str(path))  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])


def webview_available() -> bool:
    try:
        import webview  # noqa: F401
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------- ventana
STORAGE_PREFIX = "IntunePackager-wv-"


def new_storage_dir() -> Path:
    """Carpeta de datos de WebView2 NUEVA en cada arranque.

    Una carpeta fija se puede quedar bloqueada (otro proceso, un cierre brusco) o con permisos de otra
    sesión, y entonces WebView2 muestra «no puede leer ni escribir en el directorio de datos».
    Con una carpeta única por ejecución eso no puede pasar; pywebview la borra al cerrar.
    """
    import tempfile
    import uuid
    return Path(tempfile.gettempdir()) / f"{STORAGE_PREFIX}{os.getpid()}-{uuid.uuid4().hex[:8]}"


def cleanup_stale_storage(max_age_hours: float = 12) -> int:
    """Borra carpetas de WebView2 que dejaron ejecuciones cerradas a la fuerza (solo las nuestras)."""
    import shutil
    import tempfile
    import time
    removed = 0
    root = Path(tempfile.gettempdir())
    try:
        candidates = [p for p in root.iterdir() if p.is_dir() and p.name.startswith(STORAGE_PREFIX)]
    except OSError:
        return 0
    for p in candidates:
        try:
            if time.time() - p.stat().st_mtime > max_age_hours * 3600:
                shutil.rmtree(p, ignore_errors=True)
                removed += not p.exists()
        except OSError:
            continue
    return removed


WINDOW_ASK_AFTER = 60         # s sin que cargue la interfaz antes de PREGUNTAR (nunca se cambia solo)
WINDOW_ASK_EVERY = 120        # s entre preguntas si el usuario decide seguir esperando


def run_window(url: str, ask_after: float = WINDOW_ASK_AFTER, ask_every: float = WINDOW_ASK_EVERY,
               ask=None) -> bool:
    """Muestra la ventana y bloquea hasta que se cierra.

    Si la interfaz tarda en cargar, PREGUNTA al usuario si quiere seguir esperando o abrir el navegador
    (nunca cambia por su cuenta: en equipos lentos la ventana puede tardar más de un minuto).
    Devuelve False solo si el usuario eligió el navegador.
    """
    import threading

    import webview

    from . import diagnostics

    ask = ask or ask_keep_waiting
    webview.settings["ALLOW_DOWNLOADS"] = True          # por si algún enlace descarga directamente
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
    api = DesktopApi()
    window = webview.create_window(
        "Intune Packager", url, js_api=api, width=1360, height=900, min_size=(980, 680),
        background_color="#0b0f1a",
    )
    api._bind(window)
    loaded = threading.Event()
    closed = threading.Event()
    wants_browser = threading.Event()

    def on_loaded(*_):
        if not loaded.is_set():
            diagnostics.phase("Interfaz cargada en la ventana")
        loaded.set()

    window.events.loaded += on_loaded
    window.events.closed += lambda *a: (closed.set(), log.info("Ventana cerrada"))

    def watchdog():
        wait = ask_after
        while not loaded.wait(wait):
            if closed.is_set():
                return
            log.warning("La interfaz lleva %.0f s sin cargar en la ventana (%.1f s desde el inicio)",
                        wait, diagnostics.since_start())
            keep_waiting = ask()
            if loaded.is_set() or closed.is_set():
                return                        # cargó mientras el mensaje estaba abierto: se ignora la respuesta
            if not keep_waiting:
                log.warning("El usuario eligió abrir el navegador")
                wants_browser.set()
                try:
                    window.destroy()
                except Exception:
                    log.exception("No se pudo cerrar la ventana")
                return
            wait = ask_every

    threading.Thread(target=watchdog, name="window-watchdog", daemon=True).start()
    storage = new_storage_dir()
    log.info("Abriendo ventana en %s (datos de WebView2: %s)", url, storage)
    diagnostics.phase("Abriendo la ventana")
    # private_mode: pywebview borra la carpeta al cerrar y no persiste nada entre ejecuciones
    webview.start(private_mode=True, storage_path=str(storage), localization={
        "global.quitConfirmation": "¿Seguro que quieres salir?",
        "global.ok": "Aceptar", "global.cancel": "Cancelar",
        "global.saveFile": "Guardar archivo", "windows.fileFilter.allFiles": "Todos los archivos",
    })
    return not wants_browser.is_set()


def ask_keep_waiting() -> bool:
    """True = seguir esperando la ventana; False = abrir en el navegador."""
    return message_box_yesno(
        "Intune Packager",
        "La ventana está tardando más de lo normal en abrir.\n\n"
        "Sí = seguir esperando (recomendado: en equipos con antivirus o VPN puede tardar un poco)\n"
        "No = abrir en el navegador")


def message_box_yesno(title: str, text: str) -> bool:
    """Mensaje nativo Sí/No. Devuelve True si se pulsa Sí. Fuera de Windows devuelve True."""
    if os.name != "nt":
        return True
    import ctypes
    flags = 0x24  # MB_YESNO | MB_ICONQUESTION
    return ctypes.windll.user32.MessageBoxW(None, text, title, flags) == 6  # type: ignore[attr-defined]


def message_box(title: str, text: str, error: bool = False) -> None:
    """Mensaje nativo (útil en el .exe, que no tiene consola)."""
    if os.name == "nt":
        import ctypes
        flags = 0x10 if error else 0x40  # MB_ICONERROR / MB_ICONINFORMATION
        ctypes.windll.user32.MessageBoxW(None, text, title, flags)  # type: ignore[attr-defined]
    else:
        print(f"[{title}] {text}", file=sys.stderr)
