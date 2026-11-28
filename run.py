"""Arranca Intune Packager y abre el navegador.

    python run.py [--port 8765] [--host 127.0.0.1] [--no-browser]

También es el punto de entrada de IntunePackager.exe (PyInstaller).
"""
import argparse
import os
import socket
import sys
import threading
import webbrowser
from pathlib import Path

FROZEN = getattr(sys, "frozen", False)

if FROZEN and "INTUNE_PACKAGER_DATA" not in os.environ:
    # En el .exe los datos no pueden ir junto al código (se extrae a una carpeta temporal)
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "IntunePackager" / "data"
    os.environ["INTUNE_PACKAGER_DATA"] = str(base)


def free_port(host: str, preferred: int) -> int:
    for port in [preferred] + list(range(preferred + 1, preferred + 20)) + [0]:
        with socket.socket() as s:
            try:
                s.bind((host, port))
                return s.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError("No hay puertos libres")


def main():
    ap = argparse.ArgumentParser(description="Intune Packager")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()

    import uvicorn

    from app.main import app

    port = free_port(args.host, args.port)
    url = f"http://{args.host}:{port}"
    if not args.no_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    print("=" * 60)
    print("  Intune Packager")
    print(f"  Abierto en el navegador: {url}")
    print(f"  Datos: {os.environ.get('INTUNE_PACKAGER_DATA', 'data')}")
    print("  Cierra esta ventana para salir.")
    print("=" * 60)
    uvicorn.run(app, host=args.host, port=port, log_level="warning")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # que el usuario vea el error en vez de cerrarse la ventana
        print(f"\nERROR: {exc}")
        if FROZEN:
            input("Pulsa Enter para cerrar...")
        raise
