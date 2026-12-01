"""Diagnóstico de arranque: cuánto tarda cada fase y qué entorno hay (sin lanzar procesos externos).

Todo se escribe en el registro %LOCALAPPDATA%\\IntunePackager\\intune-packager.log para poder
entender por qué una instalación concreta tarda en abrir o falla al crear la ventana.
"""
from __future__ import annotations

import logging
import os
import sys
import time

log = logging.getLogger("intune_packager")
_T0 = time.perf_counter()
_BASE_AGE = 0.0   # segundos transcurridos antes de que Python empezara (extracción del .exe, etc.)


def _filetime_age() -> float | None:
    """Segundos desde la creación de ESTE proceso (Windows)."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        created, a, b, c = (wintypes.FILETIME() for _ in range(4))
        if not k32.GetProcessTimes(k32.GetCurrentProcess(), ctypes.byref(created), ctypes.byref(a),
                                   ctypes.byref(b), ctypes.byref(c)):
            return None
        ticks = (created.dwHighDateTime << 32) | created.dwLowDateTime
        return max(0.0, time.time() - (ticks / 1e7 - 11644473600))
    except Exception:
        return None


def mark_start() -> dict:
    """Llamar lo antes posible. Devuelve los tiempos previos a que arrancara Python."""
    global _BASE_AGE
    info: dict = {}
    proc = _filetime_age()
    extract = None
    meipass = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and meipass:
        try:   # carpeta temporal donde el .exe de un solo fichero se descomprime en cada arranque
            extract = max(0.0, time.time() - os.stat(meipass).st_ctime)
        except OSError:
            pass
    if extract is not None:
        info["extraccion_s"] = round(extract, 1)
        _BASE_AGE = extract
    elif proc is not None:
        _BASE_AGE = proc
    if proc is not None:
        info["proceso_s"] = round(proc, 1)
    return info


def since_start() -> float:
    """Segundos desde que el usuario lanzó el .exe (aprox.)."""
    return _BASE_AGE + (time.perf_counter() - _T0)


def phase(name: str) -> None:
    log.info("[tiempo] %s: %.1f s desde el inicio", name, since_start())


def _reg(hive, path: str, value: str):
    import winreg
    try:
        with winreg.OpenKey(hive, path) as k:
            return winreg.QueryValueEx(k, value)[0]
    except OSError:
        return None


def environment_facts() -> dict:
    """Datos que explican fallos de WebView2 o arranques lentos. Solo lecturas del registro."""
    facts: dict = {"python": sys.version.split()[0], "frozen": bool(getattr(sys, "frozen", False)),
                   "exe": sys.executable, "pid": os.getpid()}
    facts["onefile"] = bool(getattr(sys, "_MEIPASS", None)) and \
        os.path.normcase(str(getattr(sys, "_MEIPASS", ""))).startswith(os.path.normcase(os.environ.get("TEMP", "\0")))
    if os.name != "nt":
        return facts
    import ctypes
    import winreg
    try:
        facts["elevado"] = bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        pass
    facts["usuario"] = os.environ.get("USERNAME")
    clients = r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    for label, hive, path in (("webview2_equipo", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node" + clients[8:]),
                              ("webview2_usuario", winreg.HKEY_CURRENT_USER, clients)):
        v = _reg(hive, path, "pv")
        if v:
            facts[label] = v
    ie = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
    facts["proxy"] = {"activo": _reg(winreg.HKEY_CURRENT_USER, ie, "ProxyEnable"),
                      "servidor": _reg(winreg.HKEY_CURRENT_USER, ie, "ProxyServer"),
                      "pac": _reg(winreg.HKEY_CURRENT_USER, ie, "AutoConfigURL"),
                      "autodetectar": _reg(winreg.HKEY_CURRENT_USER, ie, "AutoDetect")}
    policies = []
    for hive, hname in ((winreg.HKEY_LOCAL_MACHINE, "HKLM"), (winreg.HKEY_CURRENT_USER, "HKCU")):
        for sub in (r"SOFTWARE\Policies\Microsoft\Edge", r"SOFTWARE\Policies\Microsoft\Edge\WebView2",
                    r"SOFTWARE\Policies\Microsoft\Edge\WebView2\BrowserExecutableFolder"):
            try:
                with winreg.OpenKey(hive, sub) as k:
                    policies.append(f"{hname}\\{sub} ({winreg.QueryInfoKey(k)[1]} valores)")
            except OSError:
                pass
    facts["politicas_edge"] = policies or None
    facts["windows"] = sys.getwindowsversion()._asdict() if hasattr(sys, "getwindowsversion") else None
    return facts


def log_environment() -> None:
    try:
        for k, v in environment_facts().items():
            log.info("[entorno] %s = %s", k, v)
    except Exception:
        log.exception("No se pudo recoger el entorno")
