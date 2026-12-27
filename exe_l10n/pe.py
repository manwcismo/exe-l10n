"""Minimal, read-only PE (Portable Executable) parser.

Only the structures exe-l10n needs are decoded: the DOS/COFF/optional
headers, the section table, the data directories and the resource
directory tree.  Nothing here writes to the file.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

# Data-directory indices we care about (IMAGE_DIRECTORY_ENTRY_*).
DIR_EXPORT = 0
DIR_RESOURCE = 2
DIR_SECURITY = 4  # Authenticode signature; its presence is worth a warning.

RESOURCE_TYPE_NAMES = {
    1: "cursor", 2: "bitmap", 3: "icon", 4: "menu", 5: "dialog",
    6: "string-table", 7: "font-dir", 8: "font", 9: "accelerator",
    10: "rcdata", 11: "message-table", 12: "group-cursor",
    14: "group-icon", 16: "version", 24: "manifest",
}

MACHINE_NAMES = {
    0x014C: "x86", 0x8664: "x86-64", 0x01C0: "ARM", 0xAA64: "ARM64",
    0x0200: "IA-64",
}


class PEError(ValueError):
    """Raised when a file is not a parseable PE image."""


@dataclass
class Section:
    name: str
    virtual_size: int
    virtual_address: int  # RVA
    raw_size: int
    raw_offset: int
    characteristics: int

    @property
    def raw_end(self) -> int:
        return self.raw_offset + self.raw_size

    def contains_offset(self, offset: int) -> bool:
        return self.raw_offset <= offset < self.raw_end

    def contains_rva(self, rva: int) -> bool:
        span = max(self.virtual_size, self.raw_size)
        return self.virtual_address <= rva < self.virtual_address + span

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "virtual_address": self.virtual_address,
            "virtual_size": self.virtual_size,
            "raw_offset": self.raw_offset,
            "raw_size": self.raw_size,
            "characteristics": self.characteristics,
        }


@dataclass
class ResourceEntry:
    type_id: int | str
    name_id: int | str
    language_id: int | str
    data_rva: int
    size: int
    code_page: int
    data_offset: int | None

    def to_dict(self) -> dict:
        return {
            "type": RESOURCE_TYPE_NAMES.get(self.type_id, self.type_id)
            if isinstance(self.type_id, int) else self.type_id,
            "type_id": self.type_id,
            "name_id": self.name_id,
            "language_id": self.language_id,
            "data_rva": self.data_rva,
            "data_offset": self.data_offset,
            "size": self.size,
            "code_page": self.code_page,
        }


@dataclass
class PEFile:
    data: bytes
    machine: int
    is_64bit: bool
    image_base: int
    entry_point_rva: int
    checksum: int
    timestamp: int
    characteristics: int
    sections: list[Section] = field(default_factory=list)
    directories: list[tuple[int, int]] = field(default_factory=list)
    resources: list[ResourceEntry] = field(default_factory=list)

    @property
    def machine_name(self) -> str:
        return MACHINE_NAMES.get(self.machine, hex(self.machine))

    @property
    def has_signature(self) -> bool:
        if len(self.directories) > DIR_SECURITY:
            addr, size = self.directories[DIR_SECURITY]
            return bool(addr and size)
        return False

    def section_for_offset(self, offset: int) -> Section | None:
        for section in self.sections:
            if section.contains_offset(offset):
                return section
        return None

    def rva_to_offset(self, rva: int) -> int | None:
        # RVAs inside the headers map 1:1 onto file offsets.
        if self.sections and rva < self.sections[0].raw_offset:
            return rva if rva < len(self.data) else None
        for section in self.sections:
            if section.contains_rva(rva):
                offset = section.raw_offset + (rva - section.virtual_address)
                return offset if offset < len(self.data) else None
        return None

    def offset_to_rva(self, offset: int) -> int | None:
        section = self.section_for_offset(offset)
        if section is None:
            return offset if offset < 0x1000 else None
        return section.virtual_address + (offset - section.raw_offset)

    def va_to_offset(self, va: int) -> int | None:
        if va < self.image_base:
            return None
        return self.rva_to_offset(va - self.image_base)


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def parse_pe(data: bytes) -> PEFile:
    """Parse *data* as a PE image, raising :class:`PEError` if it is not."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEError("not a PE file: missing MZ signature")
    pe_off = _u32(data, 0x3C)
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\0\0":
        raise PEError("not a PE file: missing PE signature")

    coff = pe_off + 4
    machine = _u16(data, coff)
    num_sections = _u16(data, coff + 2)
    timestamp = _u32(data, coff + 4)
    opt_size = _u16(data, coff + 16)
    characteristics = _u16(data, coff + 18)

    opt = coff + 20
    if opt + opt_size > len(data) or opt_size < 2:
        raise PEError("truncated optional header")
    magic = _u16(data, opt)
    # Fields read unconditionally below (entry point, image base) live
    # in the first 32 bytes of either optional-header flavour; a
    # shorter declared header is truncated, not a licence to read
    # whatever bytes happen to follow it.
    if opt_size < 32:
        raise PEError("truncated optional header")
    if magic == 0x20B:  # PE32+
        is_64bit = True
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        num_dirs_off, dirs_off = opt + 108, opt + 112
        checksum_off = opt + 64
    elif magic == 0x10B:  # PE32
        is_64bit = False
        image_base = _u32(data, opt + 28)
        num_dirs_off, dirs_off = opt + 92, opt + 96
        checksum_off = opt + 64
    else:
        raise PEError(f"unknown optional-header magic {magic:#x}")
    entry_point = _u32(data, opt + 16)
    checksum = _u32(data, checksum_off) if checksum_off + 4 <= opt + opt_size else 0

    directories: list[tuple[int, int]] = []
    if num_dirs_off + 4 <= opt + opt_size:
        num_dirs = min(_u32(data, num_dirs_off), 16)
        for i in range(num_dirs):
            entry = dirs_off + i * 8
            if entry + 8 <= opt + opt_size:
                directories.append((_u32(data, entry), _u32(data, entry + 4)))

    sections: list[Section] = []
    sec_off = opt + opt_size
    for i in range(num_sections):
        entry = sec_off + i * 40
        if entry + 40 > len(data):
            raise PEError("truncated section table")
        raw_name = data[entry:entry + 8].split(b"\0", 1)[0]
        sections.append(Section(
            name=raw_name.decode("ascii", "replace"),
            virtual_size=_u32(data, entry + 8),
            virtual_address=_u32(data, entry + 12),
            raw_size=_u32(data, entry + 16),
            raw_offset=_u32(data, entry + 20),
            characteristics=_u32(data, entry + 36),
        ))

    pe = PEFile(
        data=data, machine=machine, is_64bit=is_64bit,
        image_base=image_base, entry_point_rva=entry_point,
        checksum=checksum, timestamp=timestamp,
        characteristics=characteristics, sections=sections,
        directories=directories,
    )
    pe.resources = _parse_resources(pe)
    return pe


def _resource_name(data: bytes, base: int, name_field: int) -> int | str:
    if not name_field & 0x80000000:
        return name_field
    str_off = base + (name_field & 0x7FFFFFFF)
    if str_off + 2 > len(data):
        return name_field & 0x7FFFFFFF
    length = _u16(data, str_off)
    raw = data[str_off + 2:str_off + 2 + length * 2]
    return raw.decode("utf-16-le", "replace")


def _parse_resources(pe: PEFile) -> list[ResourceEntry]:
    """Walk the three-level resource tree (type / name / language)."""
    if len(pe.directories) <= DIR_RESOURCE:
        return []
    dir_rva, dir_size = pe.directories[DIR_RESOURCE]
    if not dir_rva or not dir_size:
        return []
    base = pe.rva_to_offset(dir_rva)
    if base is None:
        return []
    data = pe.data
    out: list[ResourceEntry] = []

    def walk(dir_rel: int, path: list, depth: int) -> None:
        if depth > 4:
            return
        off = base + dir_rel
        if off + 16 > len(data):
            return
        named = _u16(data, off + 12)
        ids = _u16(data, off + 14)
        for i in range(named + ids):
            entry = off + 16 + i * 8
            if entry + 8 > len(data):
                return
            name = _resource_name(data, base, _u32(data, entry))
            target = _u32(data, entry + 4)
            if target & 0x80000000:
                walk(target & 0x7FFFFFFF, path + [name], depth + 1)
            else:
                de = base + target
                if de + 16 > len(data):
                    continue
                data_rva = _u32(data, de)
                padded = (path + [name] + [0, 0, 0])[:3]
                out.append(ResourceEntry(
                    type_id=padded[0], name_id=padded[1],
                    language_id=padded[2], data_rva=data_rva,
                    size=_u32(data, de + 4), code_page=_u32(data, de + 8),
                    data_offset=pe.rva_to_offset(data_rva),
                ))

    walk(0, [], 0)
    return out
