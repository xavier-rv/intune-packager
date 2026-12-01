# -*- mode: python ; coding: utf-8 -*-
# Compilar:  pyinstaller packaging/IntunePackager.spec --noconfirm
from pathlib import Path
import os
import sys
from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).parent

a = Analysis(
    [str(ROOT / "run.py")],
    pathex=[str(ROOT)],
    datas=[(str(ROOT / "app" / "static"), "app/static"),
           (str(ROOT / "app" / "test_package_template.ps1"), "app")],
    hiddenimports=collect_submodules("uvicorn") + collect_submodules("app") + ["multipart", "python_multipart"]
    + (["webview", "webview.platforms.edgechromium", "webview.platforms.winforms", "clr"] if sys.platform == "win32" else []),
    excludes=["tkinter", "pytest", "playwright", "PIL", "numpy"],
    noarchive=False,
)
pyz = PYZ(a.pure)

# ONEDIR=1  -> carpeta IntunePackager\ (arranque rápido: no se descomprime nada en cada ejecución)
# (vacío)   -> un único IntunePackager.exe (portable, pero se descomprime en %TEMP% cada vez)
ONEDIR = os.environ.get("ONEDIR") == "1"

exe = EXE(
    pyz,
    a.scripts,
    [] if ONEDIR else a.binaries,
    [] if ONEDIR else a.datas,
    [],
    exclude_binaries=ONEDIR,
    name="IntunePackager",
    icon=str(ROOT / "packaging" / "icon.ico"),
    version=str(ROOT / "packaging" / "version_info.txt"),
    console=False,         # aplicación de ventana: sin consola negra (registro en %LOCALAPPDATA%)
    upx=False,             # UPX dispara falsos positivos en antivirus
    runtime_tmpdir=None,
)
if ONEDIR:
    coll = COLLECT(exe, a.binaries, a.datas, name="IntunePackager", upx=False)
