"""exe-l10n: a generic desktop-app localisation pipeline for PE files.

Scan a Windows executable, extract likely UI strings (plain and inside
embedded compressed resources) into a JSON translation table, then
write translations back in place under a strict length constraint,
with backup, rollback and dry-run reporting.  Pure standard library.
"""

from .l10n import (L10nError, apply_to_file, extract_table, load_table,
                   plan_apply, rollback)
from .pe import PEError, PEFile, parse_pe
from .scan import scan_pe

__version__ = "0.1.0"

__all__ = [
    "L10nError", "PEError", "PEFile", "__version__", "apply_to_file",
    "extract_table", "load_table", "parse_pe", "plan_apply", "rollback",
    "scan_pe",
]
