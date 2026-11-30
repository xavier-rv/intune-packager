"""Lector de ficheros CAB (Microsoft Cabinet) en Python puro, con extracción en streaming.

Soporta compresión NONE y MSZIP (la habitual en contenedores WiX Burn y en MSI).
Para LZX/Quantum recurre a la herramienta del sistema: expand.exe (Windows) o cabextract.
"""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
import tempfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Callable

COMP_NONE, COMP_MSZIP, COMP_QUANTUM, COMP_LZX = 0, 1, 2, 3
COMP_NAMES = {0: "sin compresión", 1: "MSZIP", 2: "Quantum", 3: "LZX"}
NO_WINDOW = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}


class CabError(Exception):
    pass


class UnsupportedCompression(CabError):
    pass


@dataclass
class CabFolder:
    offset: int
    blocks: int
    compression: int


@dataclass
class CabFile:
    name: str
    size: int
    folder_offset: int
    folder: int


@dataclass
class Cabinet:
    base: int                       # posición del CAB dentro del fichero contenedor
    size: int
    folders: list[CabFolder] = field(default_factory=list)
    files: list[CabFile] = field(default_factory=list)
    reserve_data: int = 0

    def names(self) -> list[str]:
        return [f.name for f in self.files]

    def compressions(self) -> set[str]:
        return {COMP_NAMES.get(f.compression & 0xF, str(f.compression)) for f in self.folders}


def read_cabinet(fh: BinaryIO, base: int = 0) -> Cabinet:
    fh.seek(base)
    hdr = fh.read(36)
    if len(hdr) < 36 or hdr[:4] != b"MSCF":
        raise CabError("No es un fichero CAB (falta la firma MSCF)")
    (cb_cabinet, coff_files) = struct.unpack_from("<I4xI", hdr, 8)
    (c_folders, c_files, flags) = struct.unpack_from("<HHH", hdr, 26)
    pos = base + 36
    reserve_folder = reserve_data = 0
    if flags & 0x0004:  # RESERVE_PRESENT
        fh.seek(pos)
        cb_hdr, reserve_folder, reserve_data = struct.unpack("<HBB", fh.read(4))
        pos += 4 + cb_hdr
    if flags & 0x0003:
        raise CabError("CAB multivolumen no soportado")
    cab = Cabinet(base=base, size=cb_cabinet, reserve_data=reserve_data)
    fh.seek(pos)
    for _ in range(c_folders):
        off, blocks, comp = struct.unpack("<IHH", fh.read(8))
        fh.read(reserve_folder)
        cab.folders.append(CabFolder(off, blocks, comp))
    fh.seek(base + coff_files)
    for _ in range(c_files):
        size, foff, ifolder, _date, _time, attribs = struct.unpack("<IIHHHH", fh.read(16))
        raw = bytearray()
        while (ch := fh.read(1)) not in (b"\x00", b""):
            raw += ch
        name = raw.decode("utf-8" if attribs & 0x80 else "cp1252", errors="replace").replace("\\", "/")
        cab.files.append(CabFile(name, size, foff, ifolder))
    return cab


def _folder_blocks(fh: BinaryIO, cab: Cabinet, folder: CabFolder):
    """Genera los bloques descomprimidos de una carpeta del CAB."""
    kind = folder.compression & 0xF
    if kind not in (COMP_NONE, COMP_MSZIP):
        raise UnsupportedCompression(COMP_NAMES.get(kind, str(kind)))
    fh.seek(cab.base + folder.offset)
    history = b""
    for _ in range(folder.blocks):
        head = fh.read(8)
        if len(head) < 8:
            raise CabError("CAB truncado")
        _csum, cb_data, cb_uncomp = struct.unpack("<IHH", head)
        fh.read(cab.reserve_data)
        data = fh.read(cb_data)
        if len(data) != cb_data:
            raise CabError("CAB truncado")
        if kind == COMP_NONE:
            out = data
        else:
            if data[:2] != b"CK":
                raise CabError("Bloque MSZIP sin firma CK")
            d = zlib.decompressobj(-15, zdict=history) if history else zlib.decompressobj(-15)
            out = d.decompress(data[2:]) + d.flush()
            if len(out) != cb_uncomp:
                raise CabError("Bloque MSZIP corrupto")
            history = (history + out)[-32768:]
        yield out


def extract(fh: BinaryIO, cab: Cabinet, open_target: Callable[[CabFile], BinaryIO | None]) -> None:
    """Extrae en streaming. `open_target(file)` devuelve un fichero de escritura o None para omitirlo."""
    for index, folder in enumerate(cab.folders):
        files = sorted((f for f in cab.files if f.folder == index), key=lambda f: f.folder_offset)
        if not files:
            continue
        wanted = [(f, open_target(f)) for f in files]
        if all(t is None for _, t in wanted):
            continue
        try:
            pos = 0
            i = 0
            for block in _folder_blocks(fh, cab, folder):
                start, end = pos, pos + len(block)
                while i < len(wanted):
                    f, target = wanted[i]
                    f_end = f.folder_offset + f.size
                    if f.folder_offset >= end:
                        break
                    if target is not None and f_end > start:
                        a = max(f.folder_offset, start) - start
                        b = min(f_end, end) - start
                        target.write(block[a:b])
                    if f_end <= end:
                        i += 1
                    else:
                        break
                pos = end
                if i >= len(wanted):
                    break
            if i < len(wanted) and any(f.size for f, _ in wanted[i:]):
                raise CabError("Datos insuficientes en el CAB")
        finally:
            for _, t in wanted:
                if t is not None:
                    t.close()


def extract_to_dir(path: Path, dest: Path, base: int = 0, only: set[str] | None = None,
                   rename: dict[str, str] | None = None) -> list[Path]:
    """Extrae (todo o `only`) a `dest`. `rename` traduce nombres internos a rutas relativas.
    Si la compresión no está soportada en Python usa expand.exe / cabextract."""
    rename = rename or {}
    dest.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    def target_for(name: str) -> Path:
        rel = rename.get(name, name)
        parts = [p for p in rel.replace("\\", "/").split("/") if p not in ("", ".", "..")]
        p = dest.joinpath(*parts) if parts else dest / "_"
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    with open(path, "rb") as fh:
        cab = read_cabinet(fh, base)

        def open_target(f: CabFile):
            if only is not None and f.name not in only:
                return None
            p = target_for(f.name)
            written.append(p)
            return open(p, "wb")

        try:
            extract(fh, cab, open_target)
            return written
        except UnsupportedCompression:
            for p in written:
                p.unlink(missing_ok=True)
            written.clear()
            size = cab.size
    # Compresión no soportada: herramienta del sistema sobre una copia del CAB
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        tmp = Path(tmp)
        cab_copy = tmp / "c.cab"
        with open(path, "rb") as src, open(cab_copy, "wb") as dst:
            src.seek(base)
            remaining = size
            while remaining:
                chunk = src.read(min(remaining, 4 * 1024 * 1024))
                if not chunk:
                    break
                dst.write(chunk)
                remaining -= len(chunk)
        out = tmp / "out"
        out.mkdir()
        _external_extract(cab_copy, out)
        for f in out.rglob("*"):
            if f.is_file():
                name = f.relative_to(out).as_posix()
                if only is not None and name not in only:
                    continue
                p = target_for(name)
                shutil.move(str(f), p)
                written.append(p)
    return written


def _external_extract(cab: Path, out: Path) -> None:
    if os.name == "nt":
        cmd = [os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "expand.exe"),
               "-F:*", str(cab), str(out)]
    elif shutil.which("cabextract"):
        cmd = ["cabextract", "-q", "-d", str(out), str(cab)]
    else:
        raise UnsupportedCompression("Compresión LZX/Quantum: instala cabextract para extraerla")
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600, **NO_WINDOW)
    if r.returncode != 0:
        raise CabError(f"No se pudo extraer el CAB: {r.stderr or r.stdout}")
