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


def _filetime_to_age(ticks: int, now: float) -> float:
    """FILETIME (intervalos de 100 ns desde 1601) → segundos transcurridos hasta `now` (epoch Unix)."""
    return max(0.0, now - (ticks / 1e7 - 11644473600))


def _filetime_age() -> float | None:
    """Segundos desde la creación de ESTE proceso (Windows)."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)      # propia: no toca los tipos de ctypes.windll
        k32.GetCurrentProcess.argtypes = []
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        ft = ctypes.POINTER(wintypes.FILETIME)
        k32.GetProcessTimes.argtypes = [wintypes.HANDLE, ft, ft, ft, ft]
        k32.GetProcessTimes.restype = wintypes.BOOL
        created, a, b, c = (wintypes.FILETIME() for _ in range(4))
        if not k32.GetProcessTimes(k32.GetCurrentProcess(), ctypes.byref(created), ctypes.byref(a),
                                   ctypes.byref(b), ctypes.byref(c)):
            log.warning("GetProcessTimes falló (error %s)", ctypes.get_last_error())
            return None
        return _filetime_to_age((created.dwHighDateTime << 32) | created.dwLowDateTime, time.time())
    except Exception:
        log.exception("No se pudo leer la hora de creación del proceso")
        return None


def is_onefile() -> bool:
    """True si es el .exe de un solo fichero (se descomprime en %TEMP%\\_MEI… en cada arranque).

    En la versión en carpeta, _MEIPASS está dentro de la carpeta del programa (…\\_internal).
    """
    meipass = getattr(sys, "_MEIPASS", None)
    if not (getattr(sys, "frozen", False) and meipass):
        return False
    exe_dir = os.path.normcase(os.path.dirname(os.path.abspath(sys.executable)))
    return not os.path.normcase(os.path.abspath(str(meipass))).startswith(exe_dir)


def mark_start() -> dict:
    """Llamar lo antes posible. Devuelve los tiempos previos a que arrancara Python."""
    global _BASE_AGE
    info: dict = {}
    proc = _filetime_age()
    extract = None
    if is_onefile():
        try:   # carpeta temporal donde el .exe de un solo fichero se descomprime en cada arranque
            extract = max(0.0, time.time() - os.stat(sys._MEIPASS).st_ctime)  # type: ignore[attr-defined]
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


def _safe(facts: dict, key: str, fn) -> None:
    """Un dato que falle no debe impedir que se registren los demás."""
    try:
        value = fn()
        if value is not None:
            facts[key] = value
    except Exception as exc:
        facts[key] = f"(error: {type(exc).__name__}: {exc})"


def environment_facts() -> dict:
    """Datos que explican fallos de WebView2 o arranques lentos. Solo lecturas del registro."""
    facts: dict = {"python": sys.version.split()[0], "frozen": bool(getattr(sys, "frozen", False)),
                   "exe": sys.executable, "pid": os.getpid()}
    facts["modo"] = ("un solo .exe (se descomprime en cada arranque)" if is_onefile()
                     else "carpeta" if getattr(sys, "frozen", False) else "python")
    if os.name != "nt":
        return facts
    import ctypes
    import winreg
    _safe(facts, "elevado", lambda: bool(ctypes.windll.shell32.IsUserAnAdmin()))  # type: ignore[attr-defined]
    _safe(facts, "usuario", lambda: os.environ.get("USERNAME"))
    clients = r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    _safe(facts, "webview2_equipo", lambda: _reg(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node" + clients[8:], "pv"))
    _safe(facts, "webview2_usuario", lambda: _reg(winreg.HKEY_CURRENT_USER, clients, "pv"))
    ie = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
    _safe(facts, "proxy", lambda: {
        "activo": _reg(winreg.HKEY_CURRENT_USER, ie, "ProxyEnable"),
        "servidor": _reg(winreg.HKEY_CURRENT_USER, ie, "ProxyServer"),
        "pac": _reg(winreg.HKEY_CURRENT_USER, ie, "AutoConfigURL"),
        "autodetectar": _reg(winreg.HKEY_CURRENT_USER, ie, "AutoDetect")})

    def policies():
        found = []
        for hive, hname in ((winreg.HKEY_LOCAL_MACHINE, "HKLM"), (winreg.HKEY_CURRENT_USER, "HKCU")):
            for sub in (r"SOFTWARE\Policies\Microsoft\Edge", r"SOFTWARE\Policies\Microsoft\Edge\WebView2",
                        r"SOFTWARE\Policies\Microsoft\Edge\WebView2\BrowserExecutableFolder"):
                try:
                    with winreg.OpenKey(hive, sub) as k:
                        found.append(f"{hname}\\{sub} ({winreg.QueryInfoKey(k)[1]} valores)")
                except OSError:
                    pass
        return found or None

    _safe(facts, "politicas_edge", policies)

    def windows():
        v = sys.getwindowsversion()
        return f"{v.major}.{v.minor} build {v.build} ({getattr(v, 'platform_version', '')})"

    _safe(facts, "windows", windows)
    return facts


def log_environment() -> None:
    try:
        for k, v in environment_facts().items():
            log.info("[entorno] %s = %s", k, v)
    except Exception:
        log.exception("No se pudo recoger el entorno")
