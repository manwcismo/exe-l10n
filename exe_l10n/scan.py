"""Locate strings and embedded compressed resources inside a PE image.

Three kinds of payload are recognised:

* plain printable strings (ASCII/UTF-8 runs and UTF-16LE runs);
* zlib / gzip streams, found by magic bytes and validated by actually
  decompressing them (both are in the Python standard library);
* Tauri-style asset tables: runs of 32-byte ``(key_ptr, key_len,
  data_ptr, data_len)`` records whose keys look like ``/assets/...``
  paths.  In Tauri applications the data blob is Brotli-compressed.
  Brotli has no magic bytes and is not in the standard library, so a
  blob is only decompressed when the optional ``brotli`` module happens
  to be installed; otherwise the blob is still located and reported.
"""

from __future__ import annotations

import gzip
import hashlib
import re
import struct
import zlib
from dataclasses import dataclass, field

from .pe import PEFile

try:  # Optional only; exe-l10n itself has zero dependencies.
    import brotli as _brotli
except Exception:  # pragma: no cover - depends on environment
    _brotli = None

BROTLI_AVAILABLE = _brotli is not None

def _ascii_run(min_length: int) -> re.Pattern[bytes]:
    return re.compile(rb"[\x20-\x7e]{%d,}" % min_length)


def _utf16_run(min_length: int) -> re.Pattern[bytes]:
    return re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_length)
_ZLIB_MAGICS = (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")
_GZIP_MAGIC = b"\x1f\x8b"


@dataclass
class FoundString:
    text: str
    offset: int          # offset inside its container (file or blob)
    length: int          # byte length in its encoding
    encoding: str        # "utf-8" or "utf-16-le"
    section: str | None = None

    def to_dict(self) -> dict:
        return {
            "text": self.text, "offset": self.offset,
            "length": self.length, "encoding": self.encoding,
            "section": self.section,
        }


@dataclass
class CompressedBlob:
    offset: int                 # file offset of the compressed stream
    compressed_length: int
    format: str                 # "zlib" | "gzip" | "brotli" | "unknown"
    decompressed: bytes | None = None
    key: str | None = None      # asset-table key, e.g. "/assets/app.js"
    table_entry_offset: int | None = None  # file offset of the 32B record
    section: str | None = None

    @property
    def decompressed_length(self) -> int | None:
        return len(self.decompressed) if self.decompressed is not None else None

    def to_dict(self) -> dict:
        return {
            "offset": self.offset,
            "compressed_length": self.compressed_length,
            "format": self.format,
            "decompressed_length": self.decompressed_length,
            "key": self.key,
            "table_entry_offset": self.table_entry_offset,
            "section": self.section,
        }


def find_strings(data: bytes, min_length: int = 4) -> list[FoundString]:
    """Return printable ASCII and UTF-16LE runs in *data*."""
    if not isinstance(min_length, int) or isinstance(min_length, bool) \
            or min_length < 1:
        raise ValueError("min_length must be a positive integer")
    out: list[FoundString] = []
    ascii_spans: list[tuple[int, int]] = []
    for match in _ascii_run(min_length).finditer(data):
        raw = match.group()
        if len(raw) < min_length:
            continue
        ascii_spans.append((match.start(), match.end()))
        out.append(FoundString(raw.decode("ascii"), match.start(),
                               len(raw), "utf-8"))
    for match in _utf16_run(min_length).finditer(data):
        start, end = match.start(), match.end()
        # The tail of a preceding ASCII string ("...id\0") can glue
        # itself onto a UTF-16LE run ("d\0S\0a\0...").  Trim leading
        # pairs that fall inside an ASCII run instead of dropping the
        # whole match.
        while start + 2 <= end and any(
                s <= start < e for s, e in ascii_spans):
            start += 2
        raw = data[start:end]
        if len(raw) // 2 < min_length:
            continue
        out.append(FoundString(raw.decode("utf-16-le"), start,
                               len(raw), "utf-16-le"))
    out.sort(key=lambda s: s.offset)
    return out


def looks_like_ui_text(text: str) -> bool:
    """Heuristic filter for likely user-interface copy.

    Keeps strings with at least one letter and a reasonable share of
    letters/spaces; drops paths, identifiers and symbol soup.  It is a
    starting point for a human translator, not a guarantee.
    """
    if len(text) < 2:
        return False
    letters = sum(c.isalpha() for c in text)
    if letters == 0:
        return False
    if letters / len(text) < 0.4:
        return False
    if "\\" in text or text.startswith(("/", "http://", "https://")):
        return False
    # Single-token identifiers (camelCase / snake_case / dotted) are
    # usually code, not copy.  Single capitalised words are kept.
    if " " not in text and any(c in text for c in "_./:=<>|"):
        return False
    return True


def try_decompress(blob: bytes) -> tuple[str, bytes] | None:
    """Try zlib, then gzip, then Brotli (if installed) on *blob*."""
    for fmt, wbits in (("zlib", zlib.MAX_WBITS), ("gzip", 31)):
        try:
            obj = zlib.decompressobj(wbits)
            out = obj.decompress(blob)
            out += obj.flush()
            if obj.eof and out:
                return fmt, out
        except zlib.error:
            pass
    if _brotli is not None:
        try:
            out = _brotli.decompress(blob)
            if out:
                return "brotli", out
        except Exception:
            pass
    return None


def recompress(fmt: str, data: bytes) -> bytes:
    """Recompress *data* in *fmt*; raises ValueError if unsupported."""
    if fmt == "zlib":
        return zlib.compress(data, 9)
    if fmt == "gzip":
        return gzip.compress(data, compresslevel=9, mtime=0)
    if fmt == "brotli":
        if _brotli is None:
            raise ValueError(
                "this blob is Brotli-compressed but the optional "
                "'brotli' module is not installed")
        return _brotli.compress(data, quality=11)
    raise ValueError(f"cannot recompress unknown format {fmt!r}")


def _scan_magic_streams(pe: PEFile) -> list[CompressedBlob]:
    """Find zlib/gzip streams by magic bytes, validated by decompression."""
    data = pe.data
    blobs: list[CompressedBlob] = []
    covered: list[tuple[int, int]] = []
    pos = 0
    while pos < len(data) - 2:
        nxt_zlib = min((data.find(m, pos) for m in _ZLIB_MAGICS
                        if data.find(m, pos) != -1), default=-1)
        nxt_gzip = data.find(_GZIP_MAGIC, pos)
        candidates = [p for p in (nxt_zlib, nxt_gzip) if p != -1]
        if not candidates:
            break
        start = min(candidates)
        fmt = "gzip" if data[start:start + 2] == _GZIP_MAGIC else "zlib"
        wbits = 31 if fmt == "gzip" else zlib.MAX_WBITS
        try:
            obj = zlib.decompressobj(wbits)
            out = obj.decompress(data[start:])
            out += obj.flush()
        except zlib.error:
            pos = start + 1
            continue
        if not obj.eof or not out:
            pos = start + 1
            continue
        consumed = len(data) - start - len(obj.unused_data)
        if any(s <= start < e for s, e in covered):
            pos = start + 1
            continue
        covered.append((start, start + consumed))
        section = pe.section_for_offset(start)
        blobs.append(CompressedBlob(
            offset=start, compressed_length=consumed, format=fmt,
            decompressed=out,
            section=section.name if section else None))
        pos = start + consumed
    return blobs


def _asset_record(pe: PEFile, off: int) -> CompressedBlob | None:
    """Parse one 32-byte asset-table record at *off*, or return None."""
    if off + 32 > len(pe.data):
        return None
    key_ptr, key_len, data_ptr, data_len = struct.unpack_from(
        "<QQQQ", pe.data, off)
    if not (1 <= key_len <= 512 and 1 <= data_len <= len(pe.data)):
        return None
    key_off = pe.va_to_offset(key_ptr)
    data_off = pe.va_to_offset(data_ptr)
    if key_off is None or data_off is None:
        return None
    if key_off + key_len > len(pe.data) or data_off + data_len > len(pe.data):
        return None
    raw_key = pe.data[key_off:key_off + key_len]
    try:
        key = raw_key.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not key.startswith("/") or not all(0x20 <= b < 0x7F for b in raw_key):
        return None
    blob = pe.data[data_off:data_off + data_len]
    result = try_decompress(blob)
    fmt, decompressed = result if result else ("unknown", None)
    section = pe.section_for_offset(data_off)
    return CompressedBlob(
        offset=data_off, compressed_length=data_len, format=fmt,
        decompressed=decompressed, key=key, table_entry_offset=off,
        section=section.name if section else None)


def _scan_asset_tables(pe: PEFile, min_run: int = 3) -> list[CompressedBlob]:
    """Find runs of >= *min_run* consecutive asset-table records."""
    blobs: list[CompressedBlob] = []
    off = 0
    limit = len(pe.data) - 32
    while off <= limit:
        first = _asset_record(pe, off)
        if first is None:
            off += 8
            continue
        run = [first]
        nxt = off + 32
        while nxt <= limit:
            record = _asset_record(pe, nxt)
            if record is None:
                break
            run.append(record)
            nxt += 32
        if len(run) >= min_run:
            blobs.extend(run)
            off = nxt
        else:
            off += 8
    return blobs


def find_compressed_blobs(pe: PEFile) -> list[CompressedBlob]:
    """All embedded compressed resources, deduplicated by offset.

    Asset-table entries win over magic-scan hits at the same offset
    because they carry the key and the table location (needed to patch
    ``data_len`` after recompression).
    """
    by_offset: dict[int, CompressedBlob] = {}
    for blob in _scan_magic_streams(pe):
        by_offset[blob.offset] = blob
    for blob in _scan_asset_tables(pe):
        by_offset[blob.offset] = blob
    return sorted(by_offset.values(), key=lambda b: b.offset)


@dataclass
class ScanReport:
    file_size: int
    sha256: str
    pe: PEFile
    strings: list[FoundString] = field(default_factory=list)
    blobs: list[CompressedBlob] = field(default_factory=list)

    def to_dict(self) -> dict:
        warnings = []
        if self.pe.has_signature:
            warnings.append(
                "file carries an Authenticode signature; any edit "
                "invalidates it")
        undecodable = [b for b in self.blobs if b.decompressed is None]
        if undecodable and not BROTLI_AVAILABLE:
            warnings.append(
                f"{len(undecodable)} embedded blob(s) could not be "
                "decompressed (probably Brotli; install the optional "
                "'brotli' module to read them)")
        return {
            "file_size": self.file_size,
            "sha256": self.sha256,
            "machine": self.pe.machine_name,
            "is_64bit": self.pe.is_64bit,
            "image_base": hex(self.pe.image_base),
            "entry_point_rva": self.pe.entry_point_rva,
            "has_signature": self.pe.has_signature,
            "sections": [s.to_dict() for s in self.pe.sections],
            "resources": [r.to_dict() for r in self.pe.resources],
            "string_count": len(self.strings),
            "ui_string_count": sum(
                1 for s in self.strings if looks_like_ui_text(s.text)),
            "compressed_blobs": [b.to_dict() for b in self.blobs],
            "brotli_module_available": BROTLI_AVAILABLE,
            "warnings": warnings,
        }


def scan_pe(pe: PEFile, min_length: int = 4) -> ScanReport:
    strings = find_strings(pe.data, min_length)
    for found in strings:
        section = pe.section_for_offset(found.offset)
        found.section = section.name if section else None
    return ScanReport(
        file_size=len(pe.data),
        sha256=hashlib.sha256(pe.data).hexdigest(),
        pe=pe, strings=strings, blobs=find_compressed_blobs(pe))
