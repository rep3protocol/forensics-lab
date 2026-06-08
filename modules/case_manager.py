"""Case folder management and JSON export for evidence preservation.

Each scan is stored as a self-contained case directory with raw JSON results
alongside the HTML report. JSON export enables piping findings into other
analysis tools, SIEMs, or custom scripts without re-scanning the evidence.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path


def create_case_folder(
    base_dir: Path,
    case_name: str | None = None,
    timestamp: datetime | None = None,
) -> tuple[Path, str]:
    """Create a timestamped case directory and return (path, case_id)."""
    ts = timestamp or datetime.now()
    ts_str = ts.strftime("%Y%m%d_%H%M%S")
    safe_name = _sanitize_case_name(case_name) if case_name else "scan"
    case_id = f"{ts_str}_{safe_name}"
    case_dir = base_dir / "cases" / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    return case_dir, case_id


def _sanitize_case_name(name: str) -> str:
    """Reduce case name to filesystem-safe characters."""
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in name.strip())
    return safe[:64] or "scan"


def export_json(case_dir: Path, results: dict, filename: str = "scan_results.json") -> Path:
    """Write scan results to JSON inside the case folder."""
    output_path = case_dir / filename
    with output_path.open("w", encoding="utf-8") as handle:
        json.dump(results, handle, indent=2, default=str)
    return output_path


def default_report_name(timestamp: datetime | None = None) -> str:
    """Generate the standard forensic report filename."""
    ts = timestamp or datetime.now()
    return f"forensic_report_{ts.strftime('%Y%m%d_%H%M%S')}.html"
