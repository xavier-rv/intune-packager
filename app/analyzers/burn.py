"""Lectura y extracción de instaladores WiX Burn (bundles .exe de WiX v3/v4/v5).

Un bundle Burn es: motor (PE con sección .wixburn) + contenedor UX (CAB con el manifiesto
y el asistente) + contenedor adjunto (CAB con los paquetes MSI/EXE de la cadena).
Esto permite desplegar directamente el instalador interno cuando el asistente del bundle
no respeta /quiet (p. ej. asistentes .NET propios que esperan aceptar la licencia).
"""
from __future__ import annotations

import re
import struct
from pathlib import Path
from xml.etree import ElementTree as ET

import pefile

from ..cab import CabError, Cabinet, read_cabinet

BURN_MAGIC = 0x00F14300
BUILTIN_DIRS = {
    "ProgramFiles64Folder": "C:\\Program Files\\",
    "ProgramFiles6432Folder": "C:\\Program Files\\",
    "ProgramFilesFolder": "C:\\Program Files (x86)\\",
    "CommonFiles64Folder": "C:\\Program Files\\Common Files\\",
    "CommonFilesFolder": "C:\\Program Files (x86)\\Common Files\\",
    "WindowsFolder": "C:\\Windows\\",
    "SystemFolder": "C:\\Windows\\System32\\",
}
# Indicios de un asistente .NET propio (managed bootstrapper application)
MANAGED_BA_HINTS = ("bootstrappercore", "mbahost", "mbanative", "wixtoolset.mba", "mbaprereq")


class BurnError(Exception):
    pass


def _strip(tag: str) -> str:
    return tag.split("}")[-1]


def read_section(path: Path) -> dict:
    pe = pefile.PE(str(path), fast_load=True)
    try:
        sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".wixburn"), None)
        if sec is None:
            raise BurnError("No es un bundle WiX Burn (falta la sección .wixburn)")
        data = sec.get_data()
    finally:
        pe.close()
    if len(data) < 52:
        raise BurnError("Sección .wixburn incompleta")
    magic, version = struct.unpack_from("<II", data, 0)
    if magic != BURN_MAGIC:
        raise BurnError("Firma de sección .wixburn desconocida")
    guid = data[8:24]
    stub_size, _chk, _sig_off, _sig_size, fmt, count = struct.unpack_from("<IIIIII", data, 24)
    if count > 64 or 48 + 4 * count > len(data):
        raise BurnError("Cabecera .wixburn inválida")
    sizes = list(struct.unpack_from(f"<{count}I", data, 48))
    return {"version": version, "bundle_guid": "{%s}" % str(__import__("uuid").UUID(bytes_le=guid)).upper(),
            "stub_size": stub_size, "format": fmt, "container_sizes": sizes}


def _locate_containers(path: Path, section: dict) -> list[tuple[int, int]]:
    """Devuelve (offset, tamaño) de cada contenedor, verificando la firma MSCF."""
    out = []
    pos = section["stub_size"]
    with open(path, "rb") as fh:
        for size in section["container_sizes"]:
            fh.seek(pos)
            if fh.read(4) != b"MSCF":
                raise BurnError(f"No se encuentra el contenedor en el offset {pos}")
            out.append((pos, size))
            pos += size
    return out


def _read_cab_member(path: Path, cab: Cabinet, name: str) -> bytes:
    import io

    from ..cab import extract

    class _Buffer(io.BytesIO):
        def close(self):  # extract() cierra los destinos; conservamos el contenido
            pass

    buf = _Buffer()
    with open(path, "rb") as fh:
        extract(fh, cab, lambda f: buf if f.name == name else None)
    return buf.getvalue()


def _resolve(value: str, variables: dict[str, str], depth: int = 0) -> tuple[str, list[str]]:
    """Sustituye [Variable] usando las variables del bundle y carpetas conocidas."""
    missing: list[str] = []

    def rep(m):
        name = m.group(1)
        if name in variables and depth < 5:
            v, miss = _resolve(variables[name], variables, depth + 1)
            missing.extend(miss)
            return v
        if name in BUILTIN_DIRS:
            return BUILTIN_DIRS[name]
        missing.append(name)
        return m.group(0)

    return re.sub(r"\[([A-Za-z_][\w.]*)\]", rep, value or ""), missing


def read_bundle(path: Path) -> dict:
    """Analiza el bundle sin extraer los paquetes (solo el manifiesto)."""
    section = read_section(path)
    containers = _locate_containers(path, section)
    ux_base, _ = containers[0]
    with open(path, "rb") as fh:
        ux = read_cabinet(fh, ux_base)
    manifest_name = "0" if "0" in ux.names() else None
    if manifest_name is None:
        raise BurnError("El contenedor UX no tiene manifiesto")
    xml = _read_cab_member(path, ux, manifest_name)
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise BurnError(f"Manifiesto Burn ilegible: {exc}") from exc
    if _strip(root.tag) != "BurnManifest":
        raise BurnError("El manifiesto no es un BurnManifest")

    variables: dict[str, str] = {}
    payloads: dict[str, dict] = {}
    ux_files: list[str] = []
    attached_ids: dict[str, int] = {}
    bundle = {"name": "", "version": "", "publisher": "", "per_machine": None}
    for el in root.iter():
        tag = _strip(el.tag)
        if tag == "Variable" and el.get("Id"):
            variables[el.get("Id")] = el.get("Value", "")
        elif tag == "Container":
            if el.get("Attached") == "yes" or el.get("AttachedIndex"):
                attached_ids[el.get("Id")] = int(el.get("AttachedIndex", "1"))
        elif tag == "Registration":
            bundle["version"] = el.get("Version", "")
            bundle["per_machine"] = el.get("PerMachine") == "yes"
        elif tag == "Arp":
            bundle["name"] = el.get("DisplayName", "")
            bundle["publisher"] = el.get("Publisher", "")
            bundle["version"] = el.get("DisplayVersion", bundle["version"])
    ux_el = next((e for e in root if _strip(e.tag) == "UX"), None)
    if ux_el is not None:
        ux_files = [p.get("FilePath", "") for p in ux_el if _strip(p.tag) == "Payload"]
    for el in root:
        if _strip(el.tag) == "Payload":
            payloads[el.get("Id")] = {
                "id": el.get("Id"), "file_path": el.get("FilePath", el.get("Id")),
                "size": int(el.get("FileSize", "0") or 0), "source": el.get("SourcePath", ""),
                "container": el.get("Container"), "packaging": el.get("Packaging", "embedded"),
                "download_url": el.get("DownloadUrl"),
                "attached_index": attached_ids.get(el.get("Container")),
            }
    packages = []
    chain = next((e for e in root if _strip(e.tag) == "Chain"), None)
    for pkg in (list(chain) if chain is not None else []):
        tag = _strip(pkg.tag)
        if not tag.endswith("Package"):
            continue
        kind = tag[:-len("Package")].lower()  # msi / exe / msp / msu / bundle
        refs = [payloads[r.get("Id")] for r in pkg.iter() if _strip(r.tag) == "PayloadRef" and r.get("Id") in payloads]
        props, unresolved = [], []
        for p in pkg:
            if _strip(p.tag) == "MsiProperty":
                value, miss = _resolve(p.get("Value", ""), variables)
                if miss:
                    unresolved.append(p.get("Id"))
                else:
                    props.append({"name": p.get("Id"), "value": value})
        embedded = bool(refs) and all(r["packaging"] == "embedded" and r["attached_index"] for r in refs)
        packages.append({
            "id": pkg.get("Id"), "type": kind, "version": pkg.get("Version", ""),
            "product_code": pkg.get("ProductCode", ""), "upgrade_code": pkg.get("UpgradeCode", ""),
            "per_machine": pkg.get("PerMachine") == "yes", "permanent": pkg.get("Permanent") == "yes",
            "vital": pkg.get("Vital", "yes") == "yes",
            "install_args": pkg.get("InstallArguments", pkg.get("InstallCommand", "")),
            "uninstall_args": pkg.get("UninstallArguments", pkg.get("UninstallCommand", "")),
            "size": sum(r["size"] for r in refs), "payloads": refs, "embedded": embedded,
            "setup_file": refs[0]["file_path"] if refs else "",
            "msi_properties": props, "unresolved_properties": unresolved,
        })
    main = choose_main_package(packages)
    hints = " ".join(ux_files + [p["id"] or "" for p in packages]).lower()
    return {
        "bundle_guid": section["bundle_guid"], "engine_version": section["version"],
        "name": bundle["name"], "version": bundle["version"], "publisher": bundle["publisher"],
        "per_machine": bundle["per_machine"],
        "managed_ba": any(h in hints for h in MANAGED_BA_HINTS),
        "ux_files": ux_files, "packages": packages, "main_package": main["id"] if main else None,
        "containers": len(containers),
    }


def choose_main_package(packages: list[dict]) -> dict | None:
    """El paquete principal: el MSI no permanente más grande; si no hay, el EXE más grande."""
    def score(p):
        return (p["embedded"], not p["permanent"], p["type"] == "msi", p["size"])
    cands = [p for p in packages if p["type"] in ("msi", "exe") and p["payloads"]]
    return max(cands, key=score) if cands else None


def extract_package(path: Path, bundle: dict, package_id: str, dest: Path) -> list[Path]:
    """Extrae los ficheros de un paquete de la cadena al directorio `dest`."""
    from ..cab import extract_to_dir
    pkg = next((p for p in bundle["packages"] if p["id"] == package_id), None)
    if pkg is None:
        raise BurnError(f"El bundle no contiene el paquete '{package_id}'")
    if not pkg["embedded"]:
        external = ", ".join(p["file_path"] for p in pkg["payloads"] if p["packaging"] != "embedded")
        raise BurnError("Este paquete no va dentro del .exe (se descarga o va en ficheros aparte"
                        + (f": {external}" if external else "") + ")")
    section = read_section(path)
    containers = _locate_containers(path, section)
    by_container: dict[int, dict[str, str]] = {}
    for p in pkg["payloads"]:
        by_container.setdefault(p["attached_index"], {})[p["source"]] = p["file_path"]
    out: list[Path] = []
    for idx, mapping in by_container.items():
        if idx >= len(containers):
            raise BurnError("El bundle no tiene contenedor adjunto")
        base, _size = containers[idx]
        try:
            out += extract_to_dir(path, dest, base=base, only=set(mapping), rename=mapping)
        except CabError as exc:
            raise BurnError(f"No se pudo extraer: {exc}") from exc
    expected = [m for mapping in by_container.values() for m in mapping.values()]
    missing = [m for m in expected if not any(o.as_posix().endswith(m.replace("\\", "/")) for o in out)]
    if missing:
        raise BurnError("No se encontraron en el contenedor: " + ", ".join(missing))
    return out
