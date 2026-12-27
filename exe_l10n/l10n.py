"""Translation-table extraction, in-place application and rollback.

Length rule (the core constraint of in-place patching): a translation,
once encoded, must fit in the byte length of the original string.
Shorter translations are padded (NUL bytes by default, which cleanly
terminates a C string; spaces are available for length-prefixed text
such as JavaScript literals inside a decompressed asset).  Longer
translations are handled by an explicit policy: ``error`` (default,
nothing is written), ``skip`` (leave that entry untranslated) or
``truncate`` (cut on a character boundary, then pad).
"""

from __future__ import annotations

import codecs
import hashlib
import json
import os
import shutil
import struct
from pathlib import Path

from .pe import PEFile, parse_pe
from .scan import (CompressedBlob, find_strings, looks_like_ui_text,
                   recompress, scan_pe)

TABLE_VERSION = 1
OVERFLOW_POLICIES = ("error", "skip", "truncate")
PAD_MODES = ("nul", "space")


class L10nError(RuntimeError):
    pass


# ---------------------------------------------------------------- extract

def extract_table(pe: PEFile, source_name: str = "",
                  min_length: int = 4, ui_only: bool = True) -> dict:
    """Build a translation table from plain and compressed strings."""
    report = scan_pe(pe, min_length)
    entries: dict[tuple[str, str], dict] = {}

    def add(text: str, encoding: str, occurrence: dict) -> None:
        if ui_only and not looks_like_ui_text(text):
            return
        entry = entries.setdefault((text, encoding), {
            "source": text, "translation": "", "encoding": encoding,
            "occurrences": [],
        })
        entry["occurrences"].append(occurrence)

    blob_spans = [(b.offset, b.offset + b.compressed_length)
                  for b in report.blobs]
    for found in report.strings:
        # Bytes inside a compressed stream are not plain strings.
        if any(s <= found.offset < e for s, e in blob_spans):
            continue
        add(found.text, found.encoding, {
            "kind": "plain", "offset": found.offset,
            "length": found.length, "section": found.section,
        })

    for blob in report.blobs:
        if blob.decompressed is None:
            continue
        for found in find_strings(blob.decompressed, min_length):
            add(found.text, found.encoding, {
                "kind": "compressed",
                "offset": blob.offset,
                "compressed_length": blob.compressed_length,
                "format": blob.format,
                "key": blob.key,
                "table_entry_offset": blob.table_entry_offset,
                "inner_offset": found.offset,
                "length": found.length,
            })

    ordered = sorted(entries.values(),
                     key=lambda e: e["occurrences"][0]["offset"])
    return {
        "version": TABLE_VERSION,
        "source_file": source_name,
        "source_sha256": report.sha256,
        "entries": ordered,
    }


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_table(table: object) -> dict:
    """Reject malformed tables with L10nError instead of crashing later.

    Only the fields apply actually relies on are checked; extra fields
    (section, key, ...) pass through untouched.
    """
    if not isinstance(table, dict) or not isinstance(
            table.get("entries"), list):
        raise L10nError(
            "translation table must be a JSON object with an "
            "'entries' list")
    for i, entry in enumerate(table["entries"]):
        where = f"entries[{i}]"
        if not isinstance(entry, dict):
            raise L10nError(f"{where} must be an object")
        for field in ("source", "translation"):
            if field in entry and not isinstance(entry[field], str):
                raise L10nError(f"{where}.{field} must be a string")
        encoding = entry.get("encoding", "utf-8")
        if not isinstance(encoding, str):
            raise L10nError(f"{where}.encoding must be a string")
        try:
            codecs.lookup(encoding)
        except LookupError:
            raise L10nError(
                f"{where}.encoding is not a known encoding: "
                f"{encoding!r}") from None
        occurrences = entry.get("occurrences") or []
        if not isinstance(occurrences, list):
            raise L10nError(f"{where}.occurrences must be a list")
        for j, occ in enumerate(occurrences):
            owhere = f"{where}.occurrences[{j}]"
            if not isinstance(occ, dict):
                raise L10nError(f"{owhere} must be an object")
            if occ.get("kind", "plain") not in ("plain", "compressed"):
                raise L10nError(
                    f"{owhere}.kind must be 'plain' or 'compressed'")
            for field in ("offset", "length"):
                if not _is_int(occ.get(field)):
                    raise L10nError(f"{owhere}.{field} must be an integer")
            if occ["offset"] < 0 or occ["length"] <= 0:
                raise L10nError(
                    f"{owhere} offset/length out of range")
            if occ.get("kind") == "compressed" and (
                    not _is_int(occ.get("inner_offset"))
                    or occ["inner_offset"] < 0):
                raise L10nError(
                    f"{owhere}.inner_offset must be a non-negative "
                    "integer")
    return table


def load_table(path: str | Path) -> dict:
    """Load a translation table.

    Accepts the full format produced by :func:`extract_table` and the
    shorthand ``{"original": "translation", ...}`` mapping.  In the
    shorthand form occurrences are located by searching the binary.
    Malformed tables raise :class:`L10nError` (nothing is silently
    dropped).
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict) and "entries" in raw:
        return _validate_table(raw)
    if isinstance(raw, dict):
        bad = [k for k, v in raw.items() if not isinstance(v, str)]
        if bad:
            raise L10nError(
                "shorthand table values must be strings; "
                f"offending keys: {bad!r}")
        return {
            "version": TABLE_VERSION, "source_file": "",
            "source_sha256": "",
            "entries": [
                {"source": k, "translation": v, "encoding": "utf-8",
                 "occurrences": []}
                for k, v in raw.items()
            ],
        }
    raise L10nError("translation table must be a JSON object")


# ------------------------------------------------------------------ apply

def _encode(text: str, encoding: str) -> bytes:
    try:
        return text.encode(encoding)
    except (LookupError, UnicodeEncodeError) as exc:
        raise L10nError(
            f"cannot encode {text!r} as {encoding!r}: {exc}") from exc


def _fit(encoded: bytes, capacity: int, encoding: str,
         policy: str, pad: str) -> bytes | None:
    """Fit *encoded* into *capacity* bytes; None means "skip"."""
    if len(encoded) > capacity:
        if policy == "error":
            raise L10nError(
                f"translation needs {len(encoded)} bytes but only "
                f"{capacity} are available: {encoded!r}")
        if policy == "skip":
            return None
        # truncate on a character boundary
        text = encoded.decode(encoding, "ignore")
        while text and len(_encode(text, encoding)) > capacity:
            text = text[:-1]
        encoded = _encode(text, encoding)
    pad_byte = b"\x00" if pad == "nul" else b" "
    if encoding == "utf-16-le":
        pad_unit = b"\x00\x00" if pad == "nul" else b"\x20\x00"
        return encoded + pad_unit * ((capacity - len(encoded)) // 2) \
            + b"\x00" * ((capacity - len(encoded)) % 2)
    return encoded + pad_byte * (capacity - len(encoded))


def _find_occurrences(data: bytes, source: str, encoding: str) -> list[dict]:
    needle = _encode(source, encoding)
    out, pos = [], 0
    while True:
        idx = data.find(needle, pos)
        if idx == -1:
            return out
        out.append({"kind": "plain", "offset": idx, "length": len(needle)})
        pos = idx + 1


def plan_apply(data: bytes, table: dict, policy: str = "error",
               pad: str = "nul") -> tuple[bytes, dict]:
    """Return (patched bytes, report) without touching the filesystem.

    Every occurrence is verified against the current file content
    first, so a stale table fails loudly instead of corrupting bytes.
    """
    if policy not in OVERFLOW_POLICIES:
        raise L10nError(f"unknown overflow policy {policy!r}")
    if pad not in PAD_MODES:
        raise L10nError(f"unknown pad mode {pad!r}")
    _validate_table(table)

    pe = parse_pe(data)
    report_scan = scan_pe(pe)
    blobs_by_offset = {b.offset: b for b in report_scan.blobs}

    patched = bytearray(data)
    actions: list[dict] = []
    skipped: list[dict] = []
    # Group compressed edits per blob so each blob is recompressed once.
    compressed_edits: dict[int, list[tuple[dict, dict]]] = {}
    plain_spans: list[tuple[int, int]] = []

    for entry in table.get("entries", []):
        source = entry.get("source", "")
        translation = entry.get("translation", "")
        if not source or not translation or translation == source:
            continue
        encoding = entry.get("encoding", "utf-8")
        occurrences = entry.get("occurrences") or _find_occurrences(
            data, source, encoding)
        if not occurrences:
            skipped.append({"source": source, "reason": "not found"})
            continue
        for occ in occurrences:
            if occ.get("kind") == "compressed":
                compressed_edits.setdefault(occ["offset"], []).append(
                    (entry, occ))
                continue
            offset, length = occ["offset"], occ["length"]
            expected = _encode(source, encoding)
            if data[offset:offset + length] != expected:
                raise L10nError(
                    f"stale table: bytes at {offset:#x} do not match "
                    f"{source!r}; re-run extract on this file")
            if any(offset < e and s < offset + length
                   for s, e in plain_spans):
                raise L10nError(f"overlapping entries at {offset:#x}")
            fitted = _fit(_encode(translation, encoding), length,
                          encoding, policy, pad)
            if fitted is None:
                skipped.append({"source": source, "offset": offset,
                                "reason": "translation too long"})
                continue
            plain_spans.append((offset, offset + length))
            patched[offset:offset + length] = fitted
            actions.append({"source": source, "translation": translation,
                            "kind": "plain", "offset": offset,
                            "length": length})

    for blob_offset, edits in compressed_edits.items():
        blob: CompressedBlob | None = blobs_by_offset.get(blob_offset)
        if blob is None or blob.decompressed is None:
            raise L10nError(
                f"compressed blob at {blob_offset:#x} not found or not "
                "decompressible in this file; re-run extract")
        inner = bytearray(blob.decompressed)
        blob_actions = []
        inner_spans: list[tuple[int, int]] = []
        for entry, occ in edits:
            encoding = entry.get("encoding", "utf-8")
            inner_off, length = occ["inner_offset"], occ["length"]
            expected = _encode(entry["source"], encoding)
            if bytes(inner[inner_off:inner_off + length]) != expected:
                raise L10nError(
                    f"stale table: inner bytes of blob at "
                    f"{blob_offset:#x} do not match {entry['source']!r}")
            if any(inner_off < e and s < inner_off + length
                   for s, e in inner_spans):
                raise L10nError(
                    f"overlapping entries inside blob at "
                    f"{blob_offset:#x}")
            # Length-prefixed text (JS literals etc.): pad with spaces
            # unless the caller explicitly asked for NUL padding.
            fitted = _fit(_encode(entry["translation"], encoding), length,
                          encoding, policy, pad)
            if fitted is None:
                skipped.append({"source": entry["source"],
                                "offset": blob_offset,
                                "reason": "translation too long"})
                continue
            inner_spans.append((inner_off, inner_off + length))
            inner[inner_off:inner_off + length] = fitted
            blob_actions.append({"source": entry["source"],
                                 "translation": entry["translation"],
                                 "kind": "compressed",
                                 "offset": blob_offset, "key": blob.key,
                                 "inner_offset": inner_off,
                                 "length": length})
        if not blob_actions:
            continue
        recompressed = recompress(blob.format, bytes(inner))
        if len(recompressed) > blob.compressed_length:
            message = (f"recompressed blob at {blob_offset:#x} is "
                       f"{len(recompressed)} bytes, larger than the "
                       f"original {blob.compressed_length}")
            if policy == "skip":
                skipped.append({"source": blob.key or hex(blob_offset),
                                "reason": message})
                continue
            raise L10nError(message)
        patched[blob_offset:blob_offset + blob.compressed_length] = \
            recompressed + b"\x00" * (blob.compressed_length
                                      - len(recompressed))
        if blob.table_entry_offset is not None:
            # Point the asset table at the true (shorter) stream length
            # instead of relying on trailing padding being ignored.
            struct.pack_into("<Q", patched, blob.table_entry_offset + 24,
                             len(recompressed))
        actions.extend(blob_actions)

    report = {
        "applied": actions,
        "skipped": skipped,
        "applied_count": len(actions),
        "skipped_count": len(skipped),
        "source_sha256": hashlib.sha256(data).hexdigest(),
        "result_sha256": hashlib.sha256(bytes(patched)).hexdigest(),
    }
    return bytes(patched), report


def backup_path_for(path: Path) -> Path:
    return path.with_name(path.name + ".bak")


def apply_to_file(exe: str | Path, table: dict, output: str | Path | None,
                  in_place: bool = False, policy: str = "error",
                  pad: str = "nul", dry_run: bool = False,
                  force_backup: bool = False) -> dict:
    """Apply *table* to *exe*; returns the report dict.

    Default output is ``<stem>.localized<ext>`` next to the input.
    ``in_place=True`` overwrites the input after creating ``<exe>.bak``
    (an existing backup is never overwritten unless *force_backup*).
    ``dry_run=True`` only plans and reports.
    """
    if output is not None and in_place:
        raise L10nError(
            "--output and --in-place are mutually exclusive: "
            "--in-place overwrites the input (with a .bak backup), "
            "--output writes a separate file")
    exe = Path(exe)
    data = exe.read_bytes()
    patched, report = plan_apply(data, table, policy, pad)
    if output is not None:
        destination = Path(output)
    elif in_place:
        destination = exe
    else:
        destination = exe.with_name(exe.stem + ".localized" + exe.suffix)
    if not dry_run and not in_place:
        # Writing over the input (or its backup) via --output would
        # bypass the backup that --in-place guarantees.
        resolved = destination.resolve()
        if resolved == exe.resolve():
            raise L10nError(
                "output path is the input file; use --in-place so a "
                ".bak backup is created first")
        if resolved == backup_path_for(exe).resolve():
            raise L10nError(
                "output path is the backup file "
                f"({backup_path_for(exe)}); refusing to overwrite it")
    report.update({"input": str(exe), "output": str(destination),
                   "dry_run": dry_run, "backup": None})
    if dry_run:
        return report
    if in_place:
        backup = backup_path_for(exe)
        if backup.exists() and not force_backup:
            raise L10nError(
                f"backup {backup} already exists; refusing to overwrite "
                "the original backup (use --force-backup to replace it)")
        shutil.copy2(exe, backup)
        report["backup"] = str(backup)
    tmp = destination.with_name(destination.name + ".tmp")
    tmp.write_bytes(patched)
    os.replace(tmp, destination)
    return report


def rollback(exe: str | Path, backup: str | Path | None = None,
             dry_run: bool = False) -> dict:
    """Restore *exe* from its ``.bak`` backup (kept afterwards)."""
    exe = Path(exe)
    backup = Path(backup) if backup else backup_path_for(exe)
    if not backup.exists():
        raise L10nError(f"backup not found: {backup}")
    if backup.resolve() == exe.resolve():
        raise L10nError("backup path is the exe itself; nothing to restore")
    report = {
        "input": str(exe), "backup": str(backup), "dry_run": dry_run,
        "backup_sha256": hashlib.sha256(backup.read_bytes()).hexdigest(),
        "current_sha256": hashlib.sha256(exe.read_bytes()).hexdigest()
        if exe.exists() else None,
    }
    if dry_run:
        return report
    tmp = exe.with_name(exe.name + ".tmp")
    shutil.copy2(backup, tmp)
    os.replace(tmp, exe)
    report["restored_sha256"] = hashlib.sha256(
        exe.read_bytes()).hexdigest()
    return report
