"""Build a synthetic PE32+ executable for tests.

No real .exe sample is used.  The fixture contains plain ASCII and
UTF-16LE strings, a standalone zlib stream, a Tauri-style asset table
(three 32-byte records pointing at zlib blobs -- zlib stands in for
Brotli, which is not in the Python standard library), and a resource
directory with one RCDATA entry.
"""

from __future__ import annotations

import struct
import zlib

IMAGE_BASE = 0x140000000
TEXT_RVA, RDATA_RVA, RSRC_RVA = 0x1000, 0x2000, 0x3000
TEXT_RAW, RDATA_RAW, RSRC_RAW = 0x200, 0x400, 0xA00
TEXT_SIZE, RDATA_SIZE, RSRC_SIZE = 0x200, 0x600, 0x200

DOWNLOAD_TEXT = ("Download Now and keep going with this longer "
                 "sentence for compression padding padding padding")
WELCOME_TEXT = ("Welcome Back to the application home screen with "
                "plenty of padding text for compression")
SIGNIN_TEXT = ("Sign In to your account to continue where you left "
               "off yesterday evening")
CREATE_TEXT = ("Create Account in a few steps and start using the "
               "application right away today")
ASSET_TEXTS = {
    "/assets/app.js": WELCOME_TEXT,
    "/assets/login.js": SIGNIN_TEXT,
    "/assets/signup.js": CREATE_TEXT,
}


def _rdata() -> bytes:
    buf = bytearray(RDATA_SIZE)
    cursor = 0

    def put(raw: bytes, align: int = 1) -> int:
        nonlocal cursor
        cursor = (cursor + align - 1) // align * align
        buf[cursor:cursor + len(raw)] = raw
        offset = RDATA_RAW + cursor
        cursor += len(raw)
        return offset

    def va(file_offset: int) -> int:
        return IMAGE_BASE + RDATA_RVA + (file_offset - RDATA_RAW)

    put(b"Open File\x00Settings\x00some_internal_id\x00")
    put("Save As".encode("utf-16-le") + b"\x00\x00")
    put(zlib.compress(DOWNLOAD_TEXT.encode(), level=1))

    records = []
    for key, text in ASSET_TEXTS.items():
        key_off = put(key.encode() + b"\x00")
        blob = zlib.compress(text.encode(), level=1)
        blob_off = put(blob)
        records.append((va(key_off), len(key), va(blob_off), len(blob)))
    table_off = put(b"".join(struct.pack("<QQQQ", *r) for r in records),
                    align=8)
    assert table_off >= RDATA_RAW
    return bytes(buf)


def _rsrc() -> bytes:
    payload = b"Resource Payload Text\x00"
    buf = bytearray(RSRC_SIZE)

    def directory(off: int, entry_id: int, target: int) -> None:
        struct.pack_into("<IIHHHH", buf, off, 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", buf, off + 16, entry_id, target)

    directory(0, 10, 0x80000000 | 24)    # type: RCDATA
    directory(24, 1, 0x80000000 | 48)    # name: 1
    directory(48, 0x409, 72)             # language: en-US -> data entry
    struct.pack_into("<IIII", buf, 72, RSRC_RVA + 88, len(payload), 0, 0)
    buf[88:88 + len(payload)] = payload
    return bytes(buf)


def build_synthetic_pe() -> bytes:
    data = bytearray(RSRC_RAW + RSRC_SIZE)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)          # e_lfanew
    pe = 0x80
    data[pe:pe + 4] = b"PE\0\0"
    coff = pe + 4
    struct.pack_into("<HHIIIHH", data, coff,
                     0x8664, 3, 0x66000000, 0, 0, 240, 0x0022)
    opt = coff + 20
    struct.pack_into("<H", data, opt, 0x20B)          # PE32+
    struct.pack_into("<I", data, opt + 16, TEXT_RVA)  # entry point
    struct.pack_into("<Q", data, opt + 24, IMAGE_BASE)
    struct.pack_into("<II", data, opt + 32, 0x1000, 0x200)  # alignments
    struct.pack_into("<II", data, opt + 56, 0x4000, 0x200)  # image/hdr size
    struct.pack_into("<I", data, opt + 108, 16)       # number of dirs
    # Data directory #2 (resource) at opt+112+2*8.
    struct.pack_into("<II", data, opt + 128, RSRC_RVA, RSRC_SIZE)

    sections = [
        (b".text", TEXT_RVA, TEXT_SIZE, TEXT_RAW, 0x60000020),
        (b".rdata", RDATA_RVA, RDATA_SIZE, RDATA_RAW, 0x40000040),
        (b".rsrc", RSRC_RVA, RSRC_SIZE, RSRC_RAW, 0x40000040),
    ]
    sec = opt + 240
    for i, (name, rva, size, raw, chars) in enumerate(sections):
        entry = sec + i * 40
        data[entry:entry + len(name)] = name
        struct.pack_into("<IIII", data, entry + 8, size, rva, size, raw)
        struct.pack_into("<I", data, entry + 36, chars)

    text = bytearray(TEXT_SIZE)
    text[:16] = b"\x90" * 16
    text[16:32] = b"Hello from code\x00"
    data[TEXT_RAW:TEXT_RAW + TEXT_SIZE] = text
    data[RDATA_RAW:RDATA_RAW + RDATA_SIZE] = _rdata()
    data[RSRC_RAW:RSRC_RAW + RSRC_SIZE] = _rsrc()
    return bytes(data)
