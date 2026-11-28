# -*- mode: python ; coding: utf-8 -*-
# Compilar:  pyinstaller packaging/IntunePackager.spec --noconfirm
from pathlib import Path
from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).parent

a = Analysis(
    [str(ROOT / "run.py")],
    pathex=[str(ROOT)],
    datas=[(str(ROOT / "app" / "static"), "app/static")],
    hiddenimports=collect_submodules("uvicorn") + collect_submodules("app") + ["multipart", "python_multipart"],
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
    console=True,          # la ventana muestra la URL y al cerrarla se sale de la app
    upx=False,             # UPX dispara falsos positivos en antivirus
    runtime_tmpdir=None,
)
