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


# ---------------------------------------------------------------------- carpeta de datos de WebView2
_MUTEX_HANDLE = None  # se mantiene vivo mientras dure el proceso


def acquire_single_instance(name: str = "Local\\IntunePackagerWebView") -> bool:
    """True si somos la única instancia (dueña de la carpeta de datos persistente)."""
    global _MUTEX_HANDLE
    if os.name != "nt":
        return True
    import ctypes
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel32.CreateMutexW(None, False, name)
    already = kernel32.GetLastError() == 183  # ERROR_ALREADY_EXISTS
    if handle and not already:
        _MUTEX_HANDLE = handle
        return True
    if handle:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
    return False


def kill_orphan_webviews(storage: Path) -> int:
    """Cierra procesos msedgewebview2 que siguen usando NUESTRA carpeta tras un cierre anómalo."""
    if os.name != "nt":
        return 0
    folder = str(storage.resolve()).lower()
    script = ("Get-CimInstance Win32_Process -Filter \"Name='msedgewebview2.exe'\" | "
              "ForEach-Object { '{0}|{1}' -f $_.ProcessId, $_.CommandLine }")
    try:
        out = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                             capture_output=True, text=True, timeout=20,
                             creationflags=subprocess.CREATE_NO_WINDOW).stdout  # type: ignore[attr-defined]
    except (OSError, subprocess.SubprocessError):
        return 0
    killed = 0
    for line in out.splitlines():
        pid, _, cmd = line.partition("|")
        if pid.strip().isdigit() and folder in cmd.lower():
            subprocess.run(["taskkill", "/PID", pid.strip(), "/T", "/F"], capture_output=True,
                           creationflags=subprocess.CREATE_NO_WINDOW)  # type: ignore[attr-defined]
            killed += 1
    return killed


def storage_usable(storage: Path) -> bool:
    """¿Se puede escribir en la carpeta y no está bloqueada por otro WebView2?"""
    try:
        storage.mkdir(parents=True, exist_ok=True)
        probe = storage / f".probe-{os.getpid()}"
        probe.write_bytes(b"ok")
        probe.unlink()
        lock = storage / "EBWebView" / "lockfile"
        if lock.exists():
            # Si otro proceso de WebView2 la tiene abierta, Windows no deja abrirla en escritura
            with open(lock, "a+b"):
                pass
        return True
    except OSError as exc:
        log.warning("Carpeta de WebView2 no utilizable (%s): %s", storage, exc)
        return False


def prepare_storage(storage: Path) -> Path:
    """Elige una carpeta de datos que WebView2 pueda usar sin conflictos."""
    import tempfile
    temp_dir = Path(tempfile.gettempdir()) / f"IntunePackager-webview-{os.getpid()}"
    if not acquire_single_instance():
        log.info("Ya hay otra ventana abierta: se usa una carpeta temporal propia (%s)", temp_dir)
        return temp_dir
    if storage_usable(storage):
        return storage
    killed = kill_orphan_webviews(storage)
    if killed:
        log.info("Cerrados %d procesos de WebView2 huérfanos de una ejecución anterior", killed)
        import time
        time.sleep(1.5)
        if storage_usable(storage):
            return storage
    log.warning("Se usa una carpeta temporal para WebView2: %s", temp_dir)
    return temp_dir


def run_window(url: str, storage: Path) -> None:
    """Muestra la ventana y bloquea hasta que el usuario la cierra."""
    import webview

    storage = prepare_storage(storage)
    temporary = storage.name.startswith("IntunePackager-webview-")

    webview.settings["ALLOW_DOWNLOADS"] = True          # por si algún enlace descarga directamente
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
    api = DesktopApi()
    window = webview.create_window(
        "Intune Packager", url, js_api=api, width=1360, height=900, min_size=(980, 680),
        background_color="#0b0f1a",
    )
    api._bind(window)
    window.events.loaded += lambda *a: log.info("Interfaz cargada en la ventana")
    window.events.closed += lambda *a: log.info("Ventana cerrada por el usuario")
    storage.mkdir(parents=True, exist_ok=True)
    log.info("Abriendo ventana en %s (datos de WebView2: %s)", url, storage)
    try:
        webview.start(private_mode=False, storage_path=str(storage), localization={
            "global.quitConfirmation": "¿Seguro que quieres salir?",
            "global.ok": "Aceptar", "global.cancel": "Cancelar",
            "global.saveFile": "Guardar archivo", "windows.fileFilter.allFiles": "Todos los archivos",
        })
    finally:
        if temporary:
            import shutil as _sh
            _sh.rmtree(storage, ignore_errors=True)


def message_box(title: str, text: str, error: bool = False) -> None:
    """Mensaje nativo (útil en el .exe, que no tiene consola)."""
    if os.name == "nt":
        import ctypes
        flags = 0x10 if error else 0x40  # MB_ICONERROR / MB_ICONINFORMATION
        ctypes.windll.user32.MessageBoxW(None, text, title, flags)  # type: ignore[attr-defined]
    else:
        print(f"[{title}] {text}", file=sys.stderr)
