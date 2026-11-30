"""Análisis de ejecutables PE (.exe): versión, arquitectura, firma y
detección del framework del instalador para sugerir parámetros silenciosos."""
from __future__ import annotations

import mmap
from pathlib import Path

import pefile

# (id, nombre, firmas en bytes, instalación silenciosa, desinstalación silenciosa)
FRAMEWORKS = [
    ("wix_burn", "WiX Burn bundle", [b".wixburn", b"WixBundleManifest", b"WixBurn"],
     "/quiet /norestart", "/uninstall /quiet /norestart"),
    ("inno", "Inno Setup", [b"Inno Setup Setup Data", b"InnoSetupLdrWindow", b"Inno Setup"],
     "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-", "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART"),
    ("nsis", "NSIS (Nullsoft)", [b"Nullsoft.NSIS", b"NullsoftInst", b"Nullsoft Install System"],
     "/S", "/S"),
    ("advanced_installer", "Advanced Installer", [b"Advanced Installer", b"Caphyon"],
     "/exenoui /qn /norestart", "/x /exenoui /qn /norestart"),
    ("installshield_msi", "InstallShield (MSI)", [b"InstallShield", b"ISSetupPrerequisites"],
     '/s /v"/qn /norestart"', '/s /x /v"/qn /norestart"'),
    ("squirrel", "Squirrel (Electron)", [b"Squirrel.Windows", b"SquirrelSetup", b"Update.exe --"],
     "--silent", "--uninstall -s"),
    ("installaware", "InstallAware", [b"InstallAware"], "/s", "/s MODIFY=FALSE REMOVE=TRUE UNINSTALL=YES"),
    ("setup_factory", "Setup Factory", [b"Setup Factory"], "/S", "/S"),
    ("wise", "Wise Installer", [b"WiseMain", b"Wise Installation"], "/s", "/s"),
    ("7zip_sfx", "7-Zip SFX", [b";!@Install@!UTF-8!", b"7-Zip sfx"], "-y", ""),
    ("winrar_sfx", "WinRAR SFX", [b"WinRAR SFX"], "/S", ""),
    ("msi_wrapper", "MSI Wrapper genérico", [b"MsiWrapper", b"exemsi"], "/qn", ""),
]

MACHINE = {
    0x14C: "x86",
    0x8664: "x64",
    0xAA64: "arm64",
    0x1C4: "arm",
}

MAX_SCAN = 64 * 1024 * 1024  # bytes a inspeccionar en busca de firmas


def _detect_framework(path: Path, pe: pefile.PE) -> dict | None:
    section_names = {s.Name.rstrip(b"\x00") for s in pe.sections}
    if b".wixburn" in section_names:
        fw = FRAMEWORKS[0]
        return {"id": fw[0], "name": fw[1], "silent_install": fw[3], "silent_uninstall": fw[4]}
    size = path.stat().st_size
    if size == 0:
        return None
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        head = mm[: min(size, MAX_SCAN)]
        tail = mm[max(0, size - 4 * 1024 * 1024):] if size > MAX_SCAN else b""
    blob = head + tail
    for fid, name, sigs, inst, uninst in FRAMEWORKS:
        if any(sig in blob for sig in sigs):
            return {"id": fid, "name": name, "silent_install": inst, "silent_uninstall": uninst}
    return None


def _der_trim(blob: bytes) -> bytes:
    """Recorta el relleno de alineación tras la estructura DER (SEQUENCE)."""
    if len(blob) < 2 or blob[0] != 0x30:
        return blob
    first = blob[1]
    if first < 0x80:
        return blob[: 2 + first]
    n = first & 0x7F
    length = int.from_bytes(blob[2 : 2 + n], "big")
    return blob[: 2 + n + length]


def _signer_info(path: Path, pe: pefile.PE) -> dict:
    idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    try:
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[idx]
    except IndexError:
        return {"signed": False}
    if d.VirtualAddress == 0 or d.Size == 0:
        return {"signed": False}
    info: dict = {"signed": True, "signer": None, "issuer": None, "valid_to": None}
    try:
        with open(path, "rb") as f:
            f.seek(d.VirtualAddress + 8)  # WIN_CERTIFICATE header = 8 bytes
            blob = f.read(d.Size - 8)
        from cryptography.hazmat.primitives.serialization import pkcs7
        from cryptography.x509.oid import NameOID

        certs = pkcs7.load_der_pkcs7_certificates(_der_trim(blob))
        # El firmante suele ser el certificado que no emite a ningún otro (hoja)
        subjects = {c.subject for c in certs}
        issuers = {c.issuer for c in certs if c.issuer != c.subject}
        leaves = [c for c in certs if c.subject not in issuers] or certs
        # Preferimos certificados de firma de código y no de sellado de tiempo
        leaf = leaves[0]
        for c in leaves:
            cn = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if cn and "timestamp" not in cn[0].value.lower():
                leaf = c
                break
        cn = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        icn = leaf.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        info["signer"] = cn[0].value if cn else leaf.subject.rfc4514_string()
        info["issuer"] = icn[0].value if icn else leaf.issuer.rfc4514_string()
        info["valid_to"] = leaf.not_valid_after_utc.isoformat()
        info["certificates"] = len(subjects)
    except Exception as exc:  # firma corrupta o formato no estándar
        info["parse_error"] = str(exc)
    return info


def _version_info(pe: pefile.PE) -> dict:
    out: dict[str, str] = {}
    for fi in getattr(pe, "FileInfo", None) or []:
        for entry in fi:
            if getattr(entry, "Key", b"") == b"StringFileInfo":
                for st in entry.StringTable:
                    for k, v in st.entries.items():
                        key = k.decode(errors="replace")
                        out.setdefault(key, v.decode(errors="replace").strip("\x00 "))
    if hasattr(pe, "VS_FIXEDFILEINFO") and pe.VS_FIXEDFILEINFO:
        ff = pe.VS_FIXEDFILEINFO[0]
        out["_FixedFileVersion"] = (
            f"{ff.FileVersionMS >> 16}.{ff.FileVersionMS & 0xFFFF}."
            f"{ff.FileVersionLS >> 16}.{ff.FileVersionLS & 0xFFFF}"
        )
    return out


def _manifest_level(pe: pefile.PE) -> str | None:
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return None
    for rtype in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if rtype.id != 24:  # RT_MANIFEST
            continue
        for rid in rtype.directory.entries:
            for lang in rid.directory.entries:
                d = lang.data.struct
                data = pe.get_data(d.OffsetToData, d.Size)
                for level in (b"requireAdministrator", b"highestAvailable", b"asInvoker"):
                    if level in data:
                        return level.decode()
    return None


def analyze_pe(path: Path) -> dict:
    pe = pefile.PE(str(path), fast_load=True)
    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
        ])
        vi = _version_info(pe)
        arch = MACHINE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))
        framework = _detect_framework(path, pe)
        signature = _signer_info(path, pe)
        is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        version = (vi.get("ProductVersion") or vi.get("FileVersion") or vi.get("_FixedFileVersion") or "")
        version = version.replace(",", ".").replace(" ", "")
        burn = None
        if framework and framework["id"] == "wix_burn":
            try:
                from .burn import read_bundle
                burn = read_bundle(path)
            except Exception as exc:  # bundle no estándar: seguimos con el análisis normal
                burn = {"error": f"{type(exc).__name__}: {exc}"}
        info = {
            "type": "exe",
            "burn": burn,
            "product_name": vi.get("ProductName") or vi.get("FileDescription") or "",
            "product_version": version,
            "file_version": vi.get("FileVersion", ""),
            "manufacturer": vi.get("CompanyName", ""),
            "description": vi.get("FileDescription", ""),
            "original_filename": vi.get("OriginalFilename", ""),
            "architecture": arch,
            "is_dll": is_dll,
            "framework": framework,
            "signature": signature,
            "execution_level": _manifest_level(pe),
            "subsystem": "gui" if pe.OPTIONAL_HEADER.Subsystem == 2 else "console",
        }
        if burn and not burn.get("error"):
            # El manifiesto del bundle es la fuente más fiable de nombre, versión y editor
            info["product_name"] = burn.get("name") or info["product_name"]
            info["product_version"] = burn.get("version") or info["product_version"]
            info["manufacturer"] = burn.get("publisher") or info["manufacturer"]
        return info
    finally:
        pe.close()
