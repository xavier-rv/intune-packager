"""Detección del tipo de instalador y análisis de metadatos."""
from __future__ import annotations

import hashlib
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from .msi import analyze_msi
from .pe import analyze_pe

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

SUPPORTED = {
    ".exe": "exe", ".msi": "msi", ".msp": "msp", ".msix": "msix", ".msixbundle": "msix",
    ".appx": "msix", ".appxbundle": "msix", ".ps1": "ps1", ".bat": "cmd", ".cmd": "cmd",
    ".vbs": "vbs", ".reg": "reg", ".zip": "zip",
}

TYPE_LABEL = {
    "exe": "Ejecutable (EXE)", "msi": "Windows Installer (MSI)", "msp": "Parche MSI (MSP)",
    "msix": "Paquete MSIX / APPX", "ps1": "Script PowerShell", "cmd": "Script por lotes",
    "vbs": "VBScript", "reg": "Fichero de registro", "zip": "Archivo ZIP", "unknown": "Desconocido",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sniff_type(path: Path) -> str:
    ext = path.suffix.lower()
    try:
        with open(path, "rb") as f:
            head = f.read(8)
    except OSError:
        return "unknown"
    if head.startswith(b"MZ"):
        return "exe"
    if head == OLE_MAGIC:
        return "msp" if ext == ".msp" else "msi"
    if head.startswith(b"PK"):
        if ext in (".msix", ".appx", ".msixbundle", ".appxbundle"):
            return "msix"
        try:
            with zipfile.ZipFile(path) as z:
                names = set(z.namelist())
            if "AppxManifest.xml" in names or "AppxMetadata/AppxBundleManifest.xml" in names:
                return "msix"
        except zipfile.BadZipFile:
            return "unknown"
        return "zip"
    return SUPPORTED.get(ext, "unknown")


def _analyze_msix(path: Path) -> dict:
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        manifest = None
        for cand in ("AppxManifest.xml", "AppxMetadata/AppxBundleManifest.xml"):
            if cand in names:
                manifest = z.read(cand)
                break
    info = {"type": "msix", "product_name": "", "product_version": "", "manufacturer": "",
            "architecture": "neutral", "package_family": ""}
    if manifest is None:
        return info
    root = ET.fromstring(manifest)
    for el in root.iter():
        tag = el.tag.split("}")[-1]
        if tag == "Identity" and not info["product_version"]:
            info["identity_name"] = el.get("Name", "")
            info["product_version"] = el.get("Version", "")
            info["publisher_dn"] = el.get("Publisher", "")
            info["architecture"] = el.get("ProcessorArchitecture", "neutral")
        elif tag == "DisplayName" and not info["product_name"] and el.text:
            info["product_name"] = el.text.strip()
        elif tag == "PublisherDisplayName" and not info["manufacturer"] and el.text:
            info["manufacturer"] = el.text.strip()
    if not info["product_name"]:
        info["product_name"] = info.get("identity_name", "")
    m = re.search(r"CN=([^,]+)", info.get("publisher_dn", ""))
    if not info["manufacturer"] and m:
        info["manufacturer"] = m.group(1)
    return info


def _analyze_script(path: Path, kind: str) -> dict:
    text = path.read_bytes()[:200_000].decode("utf-8", errors="replace")
    info = {"type": kind, "product_name": path.stem, "product_version": "1.0.0",
            "manufacturer": "", "architecture": "neutral", "lines": text.count("\n") + 1}
    if kind == "ps1":
        info["requires_admin"] = "#Requires -RunAsAdministrator" in text
        info["signed"] = "# SIG # Begin signature block" in text
    return info


def analyze_file(path: Path) -> dict:
    kind = sniff_type(path)
    base = {
        "file_name": path.name,
        "size": path.stat().st_size,
        "sha256": sha256_file(path),
        "type": kind,
        "type_label": TYPE_LABEL.get(kind, kind),
        "extension": path.suffix.lower(),
    }
    try:
        if kind == "exe":
            base.update(analyze_pe(path))
        elif kind == "msi":
            base.update(analyze_msi(path))
        elif kind == "msp":
            base.update({"product_name": path.stem, "product_version": "", "manufacturer": "",
                         "architecture": "neutral"})
        elif kind == "msix":
            base.update(_analyze_msix(path))
        elif kind in ("ps1", "cmd", "vbs", "reg"):
            base.update(_analyze_script(path, kind))
        else:
            base.update({"product_name": path.stem, "product_version": "", "manufacturer": "",
                         "architecture": "neutral"})
        base["parse_ok"] = True
    except Exception as exc:
        base.update({"parse_ok": False, "parse_error": f"{type(exc).__name__}: {exc}",
                     "product_name": base.get("product_name") or path.stem})
    base["type_label"] = TYPE_LABEL.get(base["type"], base["type"])
    return base


# Prioridad para elegir automáticamente el fichero de instalación de una carpeta
SETUP_PRIORITY = {"msi": 0, "exe": 1, "msix": 2, "ps1": 3, "cmd": 4, "msp": 5, "vbs": 6, "reg": 7}
SETUP_NAME_HINTS = ("setup", "install", "deploy")


def pick_setup_file(files: list[Path]) -> Path | None:
    candidates = [f for f in files if sniff_type(f) in SETUP_PRIORITY]
    if not candidates:
        return None

    def score(p: Path):
        kind = sniff_type(p)
        name = p.stem.lower()
        hint = 0 if any(h in name for h in SETUP_NAME_HINTS) else 1
        uninstall = 1 if "uninst" in name else 0
        return (uninstall, len(p.parts), hint, SETUP_PRIORITY[kind], -p.stat().st_size)

    return sorted(candidates, key=score)[0]
