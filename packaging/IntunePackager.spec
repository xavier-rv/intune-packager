# -*- mode: python ; coding: utf-8 -*-
# Compilar:  pyinstaller packaging/IntunePackager.spec --noconfirm
from pathlib import Path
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
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="IntunePackager",
    icon=str(ROOT / "packaging" / "icon.ico"),
    version=str(ROOT / "packaging" / "version_info.txt"),
    console=False,         # aplicación de ventana: sin consola negra (registro en %LOCALAPPDATA%)
    upx=False,             # UPX dispara falsos positivos en antivirus
    runtime_tmpdir=None,
)
