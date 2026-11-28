"""Generación y verificación de paquetes .intunewin, compatible con el formato
de Microsoft Win32 Content Prep Tool (IntuneWinAppUtil.exe).

Estructura:
  <setup>.intunewin  (ZIP sin compresión)
    IntuneWinPackage/Contents/IntunePackage.intunewin   -> HMAC(32) + IV(16) + AES-256-CBC(zip de la carpeta)
    IntuneWinPackage/Metadata/Detection.xml             -> claves, digest y metadatos MSI
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

TOOL_VERSION = "1.8.6.0"
CONTENT_PATH = "IntuneWinPackage/Contents/IntunePackage.intunewin"
METADATA_PATH = "IntuneWinPackage/Metadata/Detection.xml"
CHUNK = 4 * 1024 * 1024


@dataclass
class EncryptionInfo:
    key: bytes
    mac_key: bytes
    iv: bytes
    mac: bytes
    digest: bytes


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


# Formatos que ya vienen comprimidos: recomprimirlos solo cuesta tiempo
COMPRESSED_EXT = {".cab", ".zip", ".7z", ".rar", ".gz", ".msix", ".appx", ".msixbundle", ".appxbundle",
                  ".nupkg", ".jar", ".png", ".jpg", ".jpeg", ".mp4", ".iso", ".wim", ".esd", ".intunewin"}
SAMPLE = 256 * 1024


def is_compressible(path: Path) -> bool:
    """Decide si merece la pena comprimir: muestrea el principio, la mitad y el final."""
    if path.suffix.lower() in COMPRESSED_EXT:
        return False
    size = path.stat().st_size
    if size < 64 * 1024:
        return True
    import zlib
    raw = comp = 0
    with open(path, "rb") as f:
        for off in (0, size // 2, max(0, size - SAMPLE)):
            f.seek(off)
            chunk = f.read(SAMPLE)
            raw += len(chunk)
            comp += len(zlib.compress(chunk, 1))
    return comp < raw * 0.9


def zip_folder(source: Path, dest: Path) -> int:
    """Comprime el contenido de la carpeta (rutas relativas). Devuelve el tamaño."""
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6,
                         allowZip64=True) as z:
        for p in sorted(source.rglob("*")):
            rel = p.relative_to(source).as_posix()
            if p.is_dir():
                if not any(p.iterdir()):
                    z.writestr(rel + "/", b"")
                continue
            if is_compressible(p):
                z.write(p, rel, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
            else:
                z.write(p, rel, compress_type=zipfile.ZIP_STORED)
    return dest.stat().st_size


def encrypt_file(src: Path, dest: Path) -> EncryptionInfo:
    key, mac_key, iv = os.urandom(32), os.urandom(32), os.urandom(16)
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    padder = padding.PKCS7(128).padder()
    mac = hmac.new(mac_key, iv, hashlib.sha256)
    digest = hashlib.sha256()
    with open(src, "rb") as fin, open(dest, "wb") as fout:
        fout.write(b"\x00" * 32)
        fout.write(iv)
        for chunk in iter(lambda: fin.read(CHUNK), b""):
            digest.update(chunk)
            ct = encryptor.update(padder.update(chunk))
            mac.update(ct)
            fout.write(ct)
        ct = encryptor.update(padder.finalize()) + encryptor.finalize()
        mac.update(ct)
        fout.write(ct)
        mac_bytes = mac.digest()
        fout.seek(0)
        fout.write(mac_bytes)
    return EncryptionInfo(key, mac_key, iv, mac_bytes, digest.digest())


def detection_xml(setup_file: str, unencrypted_size: int, enc: EncryptionInfo,
                  msi: dict | None = None) -> str:
    """`setup_file` es la ruta relativa del instalador (con \\ como separador)."""
    name = setup_file.replace("/", "\\").split("\\")[-1]
    setup_file = setup_file.replace("/", "\\")
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<ApplicationInfo xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
        f'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ToolVersion="{TOOL_VERSION}">',
        f"  <Name>{escape(name)}</Name>",
        f"  <UnencryptedContentSize>{unencrypted_size}</UnencryptedContentSize>",
        "  <FileName>IntunePackage.intunewin</FileName>",
        f"  <SetupFile>{escape(setup_file)}</SetupFile>",
        "  <EncryptionInfo>",
        f"    <EncryptionKey>{_b64(enc.key)}</EncryptionKey>",
        f"    <MacKey>{_b64(enc.mac_key)}</MacKey>",
        f"    <InitializationVector>{_b64(enc.iv)}</InitializationVector>",
        f"    <Mac>{_b64(enc.mac)}</Mac>",
        "    <ProfileIdentifier>ProfileVersion1</ProfileIdentifier>",
        f"    <FileDigest>{_b64(enc.digest)}</FileDigest>",
        "    <FileDigestAlgorithm>SHA256</FileDigestAlgorithm>",
        "  </EncryptionInfo>",
    ]
    if msi:
        b = lambda v: "true" if v else "false"  # noqa: E731
        lines += [
            "  <MsiInfo>",
            f"    <MsiProductCode>{escape(msi.get('product_code', ''))}</MsiProductCode>",
            f"    <MsiProductVersion>{escape(msi.get('product_version', ''))}</MsiProductVersion>",
            f"    <MsiPackageCode>{escape(msi.get('package_code', ''))}</MsiPackageCode>",
            f"    <MsiUpgradeCode>{escape(msi.get('upgrade_code', ''))}</MsiUpgradeCode>",
            f"    <MsiExecutionContext>{escape(msi.get('execution_context', 'Any'))}</MsiExecutionContext>",
            "    <MsiRequiresLogon>false</MsiRequiresLogon>",
            f"    <MsiRequiresReboot>{b(msi.get('requires_reboot'))}</MsiRequiresReboot>",
            f"    <MsiIsMachineInstall>{b(msi.get('execution_context') != 'User')}</MsiIsMachineInstall>",
            f"    <MsiIsUserInstall>{b(msi.get('execution_context') == 'User')}</MsiIsUserInstall>",
            f"    <MsiIncludesServices>{b(msi.get('includes_services'))}</MsiIncludesServices>",
            f"    <MsiIncludesODBCDataSource>{b(msi.get('includes_odbc'))}</MsiIncludesODBCDataSource>",
            "    <MsiContainsSystemRegistryKeys>false</MsiContainsSystemRegistryKeys>",
            "    <MsiContainsSystemFolders>false</MsiContainsSystemFolders>",
            f"    <MsiPublisher>{escape(msi.get('manufacturer', ''))}</MsiPublisher>",
            "  </MsiInfo>",
        ]
    lines.append("</ApplicationInfo>")
    return "\n".join(lines) + "\n"


def build_intunewin(source: Path, setup_file: str, output_dir: Path,
                    msi_info: dict | None = None) -> Path:
    """Empaqueta `source` en `output_dir/<setup>.intunewin`."""
    if not (source / setup_file).is_file():
        raise FileNotFoundError(f"El fichero de instalación '{setup_file}' no está en la carpeta de origen")
    output_dir.mkdir(parents=True, exist_ok=True)
    out = output_dir / (Path(setup_file).stem + ".intunewin")
    with tempfile.TemporaryDirectory(dir=output_dir) as tmp:
        tmp = Path(tmp)
        inner_zip = tmp / "content.zip"
        size = zip_folder(source, inner_zip)
        encrypted = tmp / "IntunePackage.intunewin"
        enc = encrypt_file(inner_zip, encrypted)
        xml = detection_xml(setup_file, size, enc, msi_info)
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as z:
            z.write(encrypted, CONTENT_PATH)
            z.writestr(METADATA_PATH, xml.encode("utf-8"))
    return out


def verify_intunewin(path: Path, expected_setup: str | None = None,
                     extract_to: Path | None = None) -> dict:
    """Verifica un .intunewin: estructura, HMAC, descifrado, SHA-256 y contenido."""
    result: dict = {"ok": False, "steps": []}

    def step(name: str, ok: bool, detail: str = ""):
        result["steps"].append({"name": name, "ok": ok, "detail": detail})
        return ok

    try:
        outer = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        step("Contenedor ZIP externo", False, str(exc))
        return result
    with outer:
        names = set(outer.namelist())
        if not step("Estructura IntuneWinPackage", CONTENT_PATH in names and METADATA_PATH in names,
                    ", ".join(sorted(names))):
            return result
        root = ET.fromstring(outer.read(METADATA_PATH))
        ns = ""
        get = lambda tag: (root.findtext(f".//{ns}{tag}") or "").strip()  # noqa: E731
        try:
            key = base64.b64decode(get("EncryptionKey"))
            mac_key = base64.b64decode(get("MacKey"))
            iv = base64.b64decode(get("InitializationVector"))
            mac_expected = base64.b64decode(get("Mac"))
            digest_expected = base64.b64decode(get("FileDigest"))
            size_expected = int(get("UnencryptedContentSize"))
        except Exception as exc:
            step("Detection.xml válido", False, str(exc))
            return result
        setup = get("SetupFile")
        result["metadata"] = {
            "setup_file": setup, "unencrypted_size": size_expected,
            "tool_version": root.get("ToolVersion"), "has_msi_info": root.find("MsiInfo") is not None,
        }
        step("Detection.xml válido", len(key) == 32 and len(mac_key) == 32 and len(iv) == 16,
             f"SetupFile={setup}")
        if expected_setup is not None:
            step("SetupFile coincide", setup == expected_setup, f"{setup} / esperado {expected_setup}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            plain = tmp / "content.zip"
            decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
            unpadder = padding.PKCS7(128).unpadder()
            digest = hashlib.sha256()
            # Una sola pasada: HMAC + descifrado + SHA-256 mientras se lee el contenedor
            try:
                with outer.open(CONTENT_PATH) as f, open(plain, "wb") as out:
                    file_mac = f.read(32)
                    file_iv = f.read(16)
                    mac = hmac.new(mac_key, file_iv, hashlib.sha256)
                    for chunk in iter(lambda: f.read(CHUNK), b""):
                        mac.update(chunk)
                        data = unpadder.update(decryptor.update(chunk))
                        digest.update(data)
                        out.write(data)
                    step("IV coincide con metadatos", file_iv == iv)
                    step("HMAC-SHA256 íntegro", hmac.compare_digest(mac.digest(), mac_expected)
                         and hmac.compare_digest(file_mac, mac_expected))
                    data = unpadder.update(decryptor.finalize()) + unpadder.finalize()
                    digest.update(data)
                    out.write(data)
            except ValueError as exc:
                step("Descifrado AES-256-CBC", False, str(exc))
                return result
            step("Descifrado AES-256-CBC", True)
            step("SHA-256 del contenido", digest.digest() == digest_expected)
            step("Tamaño sin cifrar", plain.stat().st_size == size_expected,
                 f"{plain.stat().st_size} bytes")
            try:
                with zipfile.ZipFile(plain) as inner:
                    bad = inner.testzip()
                    files = [n for n in inner.namelist() if not n.endswith("/")]
                    step("ZIP interno íntegro (CRC)", bad is None, bad or f"{len(files)} ficheros")
                    step("Fichero de instalación presente", setup.replace("\\", "/") in files, setup)
                    result["files"] = files
                    if extract_to is not None:
                        inner.extractall(extract_to)
            except zipfile.BadZipFile as exc:
                step("ZIP interno íntegro (CRC)", False, str(exc))
                return result
    result["ok"] = all(s["ok"] for s in result["steps"])
    return result
