"""Command-line interface: scan / extract / apply / rollback."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .l10n import (L10nError, apply_to_file, extract_table, load_table,
                   rollback)
from .pe import PEError, parse_pe
from .scan import scan_pe


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _print_json(obj: dict) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="exe-l10n",
        description="Scan a Windows PE executable, extract UI strings "
                    "into a translation table, and write translations "
                    "back in place. Only use on software you have the "
                    "right to modify; keep a backup.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="report PE structure, strings "
                                         "and embedded compressed blobs")
    p_scan.add_argument("exe")
    p_scan.add_argument("--min-length", type=_positive_int, default=4,
                        help="minimum string length (default: 4)")
    p_scan.add_argument("--strings", action="store_true",
                        help="also list every printable string")

    p_extract = sub.add_parser("extract", help="write a translation "
                                               "table JSON")
    p_extract.add_argument("exe")
    p_extract.add_argument("-o", "--output",
                           help="table path (default: <exe>.l10n.json)")
    p_extract.add_argument("--min-length", type=_positive_int,
                           default=4,
                           help="minimum string length (default: 4)")
    p_extract.add_argument("--all", action="store_true",
                           help="keep every string, not just likely UI text")
    p_extract.add_argument("--dry-run", action="store_true",
                           help="report counts only, write nothing")

    p_apply = sub.add_parser("apply", help="write translations back "
                                           "in place (same offsets/lengths)")
    p_apply.add_argument("exe")
    p_apply.add_argument("table", help="translation table JSON")
    p_apply.add_argument("-o", "--output",
                         help="output exe (default: <stem>.localized<ext>)")
    p_apply.add_argument("--in-place", action="store_true",
                         help="overwrite the input after creating <exe>.bak")
    p_apply.add_argument("--on-overflow", choices=("error", "skip",
                                                   "truncate"),
                         default="error",
                         help="what to do when a translation is longer "
                              "than the original (default: error)")
    p_apply.add_argument("--pad", choices=("nul", "space"), default="nul",
                         help="padding for shorter translations; use "
                              "'space' for length-prefixed text")
    p_apply.add_argument("--force-backup", action="store_true",
                         help="replace an existing .bak backup")
    p_apply.add_argument("--dry-run", action="store_true",
                         help="report the plan only, write nothing")

    p_rollback = sub.add_parser("rollback", help="restore an exe from "
                                                 "its .bak backup")
    p_rollback.add_argument("exe")
    p_rollback.add_argument("--backup", help="backup path "
                                             "(default: <exe>.bak)")
    p_rollback.add_argument("--dry-run", action="store_true",
                            help="report only, restore nothing")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            pe = parse_pe(Path(args.exe).read_bytes())
            report = scan_pe(pe, args.min_length)
            out = report.to_dict()
            if args.strings:
                out["strings"] = [s.to_dict() for s in report.strings]
            _print_json(out)
        elif args.command == "extract":
            pe = parse_pe(Path(args.exe).read_bytes())
            table = extract_table(pe, source_name=Path(args.exe).name,
                                  min_length=args.min_length,
                                  ui_only=not args.all)
            if args.dry_run:
                _print_json({
                    "dry_run": True, "entries": len(table["entries"]),
                    "occurrences": sum(len(e["occurrences"])
                                       for e in table["entries"]),
                })
            else:
                output = Path(args.output) if args.output else Path(
                    args.exe + ".l10n.json")
                if output.resolve() == Path(args.exe).resolve():
                    raise L10nError(
                        "output path is the input exe; refusing to "
                        "overwrite it with the translation table")
                output.write_text(json.dumps(table, ensure_ascii=False,
                                             indent=2) + "\n",
                                  encoding="utf-8")
                _print_json({"output": str(output),
                             "entries": len(table["entries"])})
        elif args.command == "apply":
            report = apply_to_file(
                args.exe, load_table(args.table), args.output,
                in_place=args.in_place, policy=args.on_overflow,
                pad=args.pad, dry_run=args.dry_run,
                force_backup=args.force_backup)
            _print_json(report)
        elif args.command == "rollback":
            _print_json(rollback(args.exe, args.backup,
                                 dry_run=args.dry_run))
    except (L10nError, PEError, OSError, json.JSONDecodeError) as exc:
        print(f"exe-l10n: error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
