"""Generador mínimo de CAB para pruebas (NONE y MSZIP, varias carpetas)."""
import struct
import zlib


def write_cab(path, folders):
    """folders: lista de (compresión 'none'|'mszip'|'lzx', [(nombre, bytes), ...])."""
    kinds = {"none": 0, "mszip": 1, "lzx": 3}
    files_meta, data_blocks, folder_meta = [], [], []
    for fi, (comp, files) in enumerate(folders):
        stream, off = b"", 0
        for name, data in files:
            files_meta.append((name, len(data), off, fi))
            stream += data
            off += len(data)
        blocks, history = [], b""
        for i in range(0, max(len(stream), 1), 32768):
            chunk = stream[i:i + 32768]
            if comp == "mszip":
                c = zlib.compressobj(6, zlib.DEFLATED, -15, zdict=history) if history else zlib.compressobj(6, zlib.DEFLATED, -15)
                blocks.append((b"CK" + c.compress(chunk) + c.flush(), len(chunk)))
                history = (history + chunk)[-32768:]
            else:
                blocks.append((chunk, len(chunk)))
        folder_meta.append(kinds[comp])
        data_blocks.append(blocks)
    entries = b""
    for name, size, off, fi in files_meta:
        raw = name.encode("utf-8")
        attribs = 0x80 if any(b > 127 for b in raw) else 0
        entries += struct.pack("<IIHHHH", size, off, fi, 0x5B21, 0, attribs) + raw + b"\x00"
    header_len = 36 + 8 * len(folders)
    pos = header_len + len(entries)
    folder_bytes, data_bytes = b"", b""
    for fi, blocks in enumerate(data_blocks):
        folder_bytes += struct.pack("<IHH", pos + len(data_bytes), len(blocks), folder_meta[fi])
        for data, unc in blocks:
            data_bytes += struct.pack("<IHH", 0, len(data), unc) + data
    total = header_len + len(entries) + len(data_bytes)
    header = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total, 0, header_len, 0, 3, 1,
                                   len(folders), len(files_meta), 0, 0x1234, 0)
    with open(path, "wb") as f:
        f.write(header + folder_bytes + entries + data_bytes)
    return total
