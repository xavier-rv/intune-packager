"""Lector de bases de datos MSI multiplataforma (sin msilib ni Windows).

Un .msi es un fichero OLE Compound Document. Las tablas se guardan como
streams con nombres codificados y las cadenas en un "string pool" compartido.
Aquí solo leemos lo necesario para Intune: tabla Property, presencia de
algunas tablas y la información de resumen (SummaryInformation).
"""
from __future__ import annotations

import struct
from pathlib import Path

import olefile

_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"


def _mime2utf(x: int) -> str:
    return _CHARSET[x] if x < len(_CHARSET) else "_"


def decode_stream_name(name: str) -> str:
    out = []
    for ch in name:
        c = ord(ch)
        if 0x3800 <= c < 0x4800:
            c -= 0x3800
            out.append(_mime2utf(c & 0x3F))
            out.append(_mime2utf((c >> 6) & 0x3F))
        elif 0x4800 <= c < 0x4840:
            out.append(_mime2utf(c - 0x4800))
        elif c == 0x4840:
            out.append("!")
        else:
            out.append(ch)
    return "".join(out)


class MsiReader:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.ole = olefile.OleFileIO(str(self.path))
        self.streams: dict[str, list[str]] = {}
        for entry in self.ole.listdir(streams=True, storages=False):
            if len(entry) == 1:
                self.streams[decode_stream_name(entry[0])] = entry
        self._load_strings()

    def close(self) -> None:
        self.ole.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _read(self, name: str) -> bytes | None:
        entry = self.streams.get(name)
        if entry is None:
            return None
        return self.ole.openstream(entry).read()

    def _load_strings(self) -> None:
        pool = self._read("!_StringPool") or b""
        data = self._read("!_StringData") or b""
        if len(pool) < 4:
            raise ValueError("MSI sin string pool")
        words = struct.unpack(f"<{len(pool) // 2}H", pool[: len(pool) // 2 * 2])
        self.codepage = words[0] | ((words[1] & 0x7FFF) << 16)
        self.long_refs = bool(words[1] & 0x8000)
        encoding = f"cp{self.codepage}" if self.codepage not in (0, 65001) else "utf-8"
        try:
            "".encode(encoding)
        except LookupError:
            encoding = "cp1252"
        self.strings: list[str] = [""]
        count = len(words) // 2
        i, offset = 1, 0
        while i < count:
            length, refs = words[i * 2], words[i * 2 + 1]
            if length == 0 and refs == 0:
                self.strings.append("")
                i += 1
                continue
            if length == 0 and i + 1 < count:
                length = (refs << 16) + words[i * 2 + 2]
                i += 2
            else:
                i += 1
            raw = data[offset : offset + length]
            offset += length
            self.strings.append(raw.decode(encoding, errors="replace"))

    def has_table(self, name: str) -> bool:
        data = self._read("!" + name)
        return bool(data)

    def string_table(self, name: str, columns: int) -> list[list[str]]:
        """Lee una tabla cuyas columnas son todas cadenas."""
        data = self._read("!" + name) or b""
        ref = 3 if self.long_refs else 2
        rows = len(data) // (ref * columns)
        cols = []
        for c in range(columns):
            col = []
            for r in range(rows):
                pos = (c * rows + r) * ref
                idx = int.from_bytes(data[pos : pos + ref], "little")
                col.append(self.strings[idx] if idx < len(self.strings) else "")
            cols.append(col)
        return [list(row) for row in zip(*cols)]

    def properties(self) -> dict[str, str]:
        return {k: v for k, v in self.string_table("Property", 2)}

    def summary(self) -> dict:
        meta = self.ole.get_metadata()

        def s(v):
            if isinstance(v, bytes):
                return v.decode("cp1252", errors="replace")
            return v

        return {
            "title": s(meta.title),
            "subject": s(meta.subject),
            "author": s(meta.author),
            "template": s(meta.template),
            "package_code": s(meta.revision_number),
            "word_count": getattr(meta, "num_words", 0) or 0,
        }


def analyze_msi(path: Path) -> dict:
    with MsiReader(path) as r:
        props = r.properties()
        summ = r.summary()
        template = (summ.get("template") or "").split(";")[0].strip().lower()
        arch = {
            "intel": "x86", "x64": "x64", "amd64": "x64", "intel64": "x64",
            "arm64": "arm64", "arm": "arm",
        }.get(template, "x86" if template == "" else template)
        allusers = props.get("ALLUSERS", "")
        per_user = props.get("MSIINSTALLPERUSER", "")
        if allusers == "1":
            context = "System"
        elif allusers == "2":
            context = "User" if per_user == "1" else "Any"
        else:
            context = "User"
        word_count = summ.get("word_count") or 0
        reboot_props = props.get("REBOOT", "").upper()
        return {
            "type": "msi",
            "product_name": props.get("ProductName", ""),
            "product_version": props.get("ProductVersion", ""),
            "manufacturer": props.get("Manufacturer", ""),
            "product_code": props.get("ProductCode", ""),
            "upgrade_code": props.get("UpgradeCode", ""),
            "package_code": summ.get("package_code") or "",
            "product_language": props.get("ProductLanguage", ""),
            "architecture": arch,
            "execution_context": context,
            "requires_elevation": not bool(word_count & 8),
            "allusers": allusers,
            "includes_services": r.has_table("ServiceInstall"),
            "includes_odbc": r.has_table("ODBCDataSource"),
            "requires_reboot": reboot_props == "FORCE" or r.has_table("ScheduleReboot"),
            "has_custom_actions": r.has_table("CustomAction"),
            "properties_count": len(props),
        }
