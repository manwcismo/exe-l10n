import hashlib
import struct
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from exe_l10n import (L10nError, PEError, apply_to_file, extract_table,
                      load_table, parse_pe, plan_apply, rollback, scan_pe)
from exe_l10n.scan import find_strings
from exe_l10n.cli import main as cli_main
from pe_fixture import (DOWNLOAD_TEXT, WELCOME_TEXT, build_synthetic_pe)

TRANSLATIONS = {
    "Open File": "打开",            # 6 bytes <= 9
    "Settings": "设置",             # 6 bytes <= 8
    "Save As": "保存文件",          # 4 UTF-16 units <= 7
    DOWNLOAD_TEXT: "立即下载",
    WELCOME_TEXT: "欢迎回来",
}


def filled_table(data: bytes) -> dict:
    table = extract_table(parse_pe(data), source_name="app.exe")
    for entry in table["entries"]:
        if entry["source"] in TRANSLATIONS:
            entry["translation"] = TRANSLATIONS[entry["source"]]
    return table


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.data = build_synthetic_pe()
        self.pe = parse_pe(self.data)
        self.report = scan_pe(self.pe)

    def test_pe_structure(self):
        self.assertEqual(self.pe.machine_name, "x86-64")
        self.assertTrue(self.pe.is_64bit)
        self.assertEqual([s.name for s in self.pe.sections],
                         [".text", ".rdata", ".rsrc"])
        self.assertFalse(self.pe.has_signature)

    def test_resource_directory(self):
        self.assertEqual(len(self.pe.resources), 1)
        resource = self.pe.resources[0]
        self.assertEqual(resource.type_id, 10)
        self.assertEqual(resource.language_id, 0x409)
        start = resource.data_offset
        self.assertEqual(self.data[start:start + resource.size],
                         b"Resource Payload Text\x00")

    def test_strings_and_blobs(self):
        texts = {s.text for s in self.report.strings}
        self.assertIn("Open File", texts)
        self.assertIn("Save As", texts)
        # 1 standalone zlib stream + 3 asset-table blobs.
        self.assertEqual(len(self.report.blobs), 4)
        keys = {b.key for b in self.report.blobs if b.key}
        self.assertEqual(keys, {"/assets/app.js", "/assets/login.js",
                                "/assets/signup.js"})
        for blob in self.report.blobs:
            self.assertEqual(blob.format, "zlib")
            self.assertIsNotNone(blob.decompressed)

    def test_rejects_non_pe(self):
        with self.assertRaises(Exception):
            parse_pe(b"this is not an executable at all........")


class ExtractTests(unittest.TestCase):
    def setUp(self):
        self.data = build_synthetic_pe()
        self.table = extract_table(parse_pe(self.data),
                                   source_name="app.exe")
        self.by_source = {e["source"]: e for e in self.table["entries"]}

    def test_ui_strings_extracted_with_locations(self):
        for source in TRANSLATIONS:
            self.assertIn(source, self.by_source)
            entry = self.by_source[source]
            self.assertEqual(entry["translation"], "")
            self.assertTrue(entry["occurrences"])
            for occ in entry["occurrences"]:
                self.assertIn("offset", occ)
                self.assertIn("length", occ)

    def test_non_ui_strings_filtered(self):
        self.assertNotIn("some_internal_id", self.by_source)
        self.assertNotIn("/assets/app.js", self.by_source)

    def test_utf16_and_compressed_occurrences(self):
        save = self.by_source["Save As"]
        self.assertEqual(save["encoding"], "utf-16-le")
        self.assertEqual(save["occurrences"][0]["length"], 14)
        welcome = self.by_source[WELCOME_TEXT]["occurrences"][0]
        self.assertEqual(welcome["kind"], "compressed")
        self.assertEqual(welcome["key"], "/assets/app.js")
        self.assertIsNotNone(welcome["table_entry_offset"])


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.data = build_synthetic_pe()
        self.table = filled_table(self.data)

    def test_roundtrip_plain_and_compressed(self):
        patched, report = plan_apply(self.data, self.table)
        self.assertEqual(len(patched), len(self.data))
        self.assertEqual(report["applied_count"], 5)
        self.assertIn("打开".encode(), patched)
        self.assertNotIn(b"Open File", patched)
        self.assertIn("保存文件".encode("utf-16-le"), patched)
        # Compressed payloads really contain the translations now.
        blobs = scan_pe(parse_pe(patched)).blobs
        inner = b"".join(b.decompressed or b"" for b in blobs)
        self.assertIn("立即下载".encode(), inner)
        self.assertIn("欢迎回来".encode(), inner)
        self.assertNotIn(b"Welcome Back", inner)

    def test_overflow_error_writes_nothing(self):
        table = {"entries": [{"source": "Open File",
                              "translation": "打开文件对话框",
                              "encoding": "utf-8", "occurrences": []}]}
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "app.exe"
            exe.write_bytes(self.data)
            with self.assertRaises(L10nError):
                apply_to_file(exe, table, None)
            self.assertFalse((Path(tmp) / "app.localized.exe").exists())
            self.assertEqual(exe.read_bytes(), self.data)

    def test_overflow_skip_and_truncate(self):
        table = {"entries": [{"source": "Open File",
                              "translation": "打开文件对话框",
                              "encoding": "utf-8", "occurrences": []}]}
        patched, report = plan_apply(self.data, table, policy="skip")
        self.assertEqual(report["applied_count"], 0)
        self.assertEqual(report["skipped_count"], 1)
        self.assertEqual(patched, self.data)

        patched, report = plan_apply(self.data, table, policy="truncate")
        self.assertEqual(report["applied_count"], 1)
        self.assertEqual(len(patched), len(self.data))
        self.assertIn("打开文".encode(), patched)  # 9 bytes exactly

    def test_stale_table_rejected(self):
        table = filled_table(self.data)
        for entry in table["entries"]:
            if entry["source"] == "Settings":
                entry["occurrences"][0]["offset"] += 1
        with self.assertRaises(L10nError):
            plan_apply(self.data, table)

    def test_shorthand_table(self):
        table = {"entries": [{"source": "Settings", "translation": "设置",
                              "encoding": "utf-8", "occurrences": []}]}
        patched, report = plan_apply(self.data, table)
        self.assertEqual(report["applied_count"], 1)
        self.assertIn("设置".encode(), patched)


class FileWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.data = build_synthetic_pe()
        self.tmp = tempfile.TemporaryDirectory()
        self.exe = Path(self.tmp.name) / "app.exe"
        self.exe.write_bytes(self.data)
        self.table = filled_table(self.data)

    def tearDown(self):
        self.tmp.cleanup()

    def test_dry_run_writes_nothing(self):
        report = apply_to_file(self.exe, self.table, None, dry_run=True)
        self.assertTrue(report["dry_run"])
        self.assertGreater(report["applied_count"], 0)
        self.assertFalse(Path(report["output"]).exists())
        self.assertEqual(self.exe.read_bytes(), self.data)

    def test_backup_and_rollback(self):
        original_hash = hashlib.sha256(self.data).hexdigest()
        report = apply_to_file(self.exe, self.table, None, in_place=True)
        backup = Path(report["backup"])
        self.assertTrue(backup.exists())
        self.assertEqual(backup.read_bytes(), self.data)
        self.assertIn("打开".encode(), self.exe.read_bytes())
        # A second in-place apply must not clobber the original backup.
        with self.assertRaises(L10nError):
            apply_to_file(self.exe, self.table, None, in_place=True)
        # Rollback: dry-run first, then for real.
        dry = rollback(self.exe, dry_run=True)
        self.assertTrue(dry["dry_run"])
        self.assertNotEqual(
            hashlib.sha256(self.exe.read_bytes()).hexdigest(),
            original_hash)
        result = rollback(self.exe)
        self.assertEqual(result["restored_sha256"], original_hash)
        self.assertEqual(self.exe.read_bytes(), self.data)

    def test_cli_end_to_end(self):
        table_path = Path(self.tmp.name) / "table.json"
        self.assertEqual(cli_main(["scan", str(self.exe)]), 0)
        self.assertEqual(cli_main(
            ["extract", str(self.exe), "-o", str(table_path)]), 0)
        table = json.loads(table_path.read_text(encoding="utf-8"))
        for entry in table["entries"]:
            if entry["source"] in TRANSLATIONS:
                entry["translation"] = TRANSLATIONS[entry["source"]]
        table_path.write_text(json.dumps(table, ensure_ascii=False),
                              encoding="utf-8")
        self.assertEqual(cli_main(
            ["apply", str(self.exe), str(table_path), "--dry-run"]), 0)
        self.assertFalse(
            (Path(self.tmp.name) / "app.localized.exe").exists())
        self.assertEqual(cli_main(
            ["apply", str(self.exe), str(table_path), "--in-place"]), 0)
        self.assertIn("打开".encode(), self.exe.read_bytes())
        self.assertEqual(cli_main(["rollback", str(self.exe)]), 0)
        self.assertEqual(self.exe.read_bytes(), self.data)


class RobustnessTests(unittest.TestCase):
    def setUp(self):
        self.data = build_synthetic_pe()

    def test_truncated_optional_header_is_pe_error(self):
        data = bytearray(0x40 + 24 + 2)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x40)
        data[0x40:0x44] = b"PE\0\0"
        struct.pack_into("<H", data, 0x44 + 16, 2)     # opt_size
        struct.pack_into("<H", data, 0x44 + 20, 0x20B)  # PE32+ magic
        with self.assertRaises(PEError):
            parse_pe(bytes(data))

    def test_min_length_below_four_is_honoured(self):
        found = find_strings(b"\x00Hi\x00Hello\x00", min_length=2)
        self.assertEqual([f.text for f in found], ["Hi", "Hello"])
        with self.assertRaises(ValueError):
            find_strings(b"Hello", min_length=0)

    def test_malformed_tables_raise_l10n_error(self):
        bad_tables = [
            {"entries": "nope"},
            {"entries": [42]},
            {"entries": [{"source": "Open File", "translation": 3}]},
            {"entries": [{"source": "Open File", "translation": "x",
                          "encoding": "bogus-codec", "occurrences": []}]},
            {"entries": [{"source": "Open File", "translation": "x",
                          "occurrences": [{"kind": "plain",
                                           "offset": "x", "length": 9}]}]},
            {"entries": [{"source": "Open File", "translation": "x",
                          "occurrences": [{"kind": "plain",
                                           "offset": -1, "length": 9}]}]},
        ]
        for table in bad_tables:
            with self.assertRaises(L10nError, msg=repr(table)):
                plan_apply(self.data, table)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "table.json"
            path.write_text('{"Open File": 3}', encoding="utf-8")
            with self.assertRaises(L10nError):
                load_table(path)

    def test_output_over_input_or_backup_refused(self):
        table = {"entries": [{"source": "Settings", "translation": "设置",
                              "encoding": "utf-8", "occurrences": []}]}
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "app.exe"
            exe.write_bytes(self.data)
            with self.assertRaises(L10nError):
                apply_to_file(exe, table, exe)  # would bypass backup
            self.assertEqual(exe.read_bytes(), self.data)
            with self.assertRaises(L10nError):
                apply_to_file(exe, table, Path(str(exe) + ".bak"))
            with self.assertRaises(L10nError):
                apply_to_file(exe, table, Path(tmp) / "out.exe",
                              in_place=True)
            self.assertFalse(Path(str(exe) + ".bak").exists())

    def test_overlapping_compressed_entries_rejected(self):
        table = filled_table(self.data)
        welcome = next(e for e in table["entries"]
                       if e["source"] == WELCOME_TEXT)
        duplicate = json.loads(json.dumps(welcome))
        duplicate["translation"] = "欢迎"
        table["entries"].append(duplicate)
        with self.assertRaises(L10nError):
            plan_apply(self.data, table)


if __name__ == "__main__":
    unittest.main()
