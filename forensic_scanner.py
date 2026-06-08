#!/usr/bin/env python3
"""
ForensicScanner — Digital forensics evidence collection and analysis tool.

Scans a directory, computes cryptographic hashes (chain of custody), extracts
metadata (EXIF, PDF), searches for keywords, verifies file signatures, detects
duplicates, and produces a professional HTML evidence report with timeline view.

Usage:
    python forensic_scanner.py <path> [investigator_name]
    python forensic_scanner.py ./evidence "Det. Smith" --keywords "password,secret"
    python forensic_scanner.py ./evidence --keywords-file keywords.txt --output report.html
    python forensic_scanner.py ./evidence --type image --no-recurse
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from modules.case_manager import create_case_folder, default_report_name, export_json
from modules.duplicates import find_duplicates
from modules.file_signature import verify_signature
from modules.hasher import hash_file
from modules.keyword_search import compile_patterns, load_keywords, search_file
from modules.metadata import classify_file_type, extract_exif, extract_pdf_metadata
from modules.report import generate_report

VERSION = "1.0.0"

TYPE_FILTERS = {"image", "pdf", "video", "other"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forensic_scanner",
        description="Digital forensics scanner — hash, metadata, keyword search, and HTML report.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s ./evidence "Det. Smith"
  %(prog)s ./evidence --keywords "password,API key,confidential"
  %(prog)s ./evidence --keywords-file keywords.txt --output my_report.html
  %(prog)s ./photos --type image --no-recurse
        """,
    )
    parser.add_argument(
        "path",
        help="Directory or file path to scan",
    )
    parser.add_argument(
        "investigator",
        nargs="?",
        default="Unknown",
        help="Investigator name for chain-of-custody documentation",
    )
    parser.add_argument(
        "--keywords", "-k",
        help="Comma-separated keywords or regex patterns to search for",
    )
    parser.add_argument(
        "--keywords-file", "-kf",
        help="Path to a file with one keyword/pattern per line",
    )
    parser.add_argument(
        "--output", "-o",
        help="Report filename (default: forensic_report_YYYYMMDD_HHMMSS.html in case folder)",
    )
    parser.add_argument(
        "--no-recurse",
        action="store_true",
        help="Do not scan subdirectories",
    )
    parser.add_argument(
        "--type", "-t",
        choices=sorted(TYPE_FILTERS),
        help="Filter results to a single file type category",
    )
    parser.add_argument(
        "--case-name",
        help="Custom case name for the case folder (default: derived from path)",
    )
    parser.add_argument(
        "--literal-keywords",
        action="store_true",
        help="Treat keywords as literal strings, not regex patterns",
    )
    parser.add_argument(
        "--version", "-v",
        action="version",
        version=f"ForensicScanner {VERSION}",
    )
    return parser


def _file_timestamps(filepath: Path) -> dict[str, str]:
    """Collect filesystem timestamps — critical for timeline reconstruction."""
    stat = filepath.stat()
    return {
        "created": datetime.fromtimestamp(stat.st_birthtime).isoformat(),
        "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
        "accessed": datetime.fromtimestamp(stat.st_atime).isoformat(),
    }


def _collect_files(
    scan_path: Path,
    recurse: bool,
    type_filter: str | None,
) -> list[Path]:
    """Gather scannable files, optionally filtered by type and recursion depth."""
    if scan_path.is_file():
        candidates = [scan_path]
    elif scan_path.is_dir():
        if recurse:
            candidates = [p for p in scan_path.rglob("*") if p.is_file()]
        else:
            candidates = [p for p in scan_path.iterdir() if p.is_file()]
    else:
        return []

    if type_filter:
        candidates = [
            p for p in candidates
            if classify_file_type(p) == type_filter
        ]
    return sorted(candidates)


def scan_file(
    filepath: Path,
    patterns: list | None = None,
) -> dict:
    """Analyze a single evidence file and return a structured record."""
    file_type = classify_file_type(filepath)
    record: dict = {
        "path": str(filepath),
        "filename": filepath.name,
        "file_type": file_type,
        "size": filepath.stat().st_size,
        "timestamps": _file_timestamps(filepath),
        "hashes": hash_file(filepath),
        "signature": verify_signature(filepath),
    }

    if file_type == "image":
        record["exif"] = extract_exif(filepath)
    elif file_type == "pdf":
        record["pdf_metadata"] = extract_pdf_metadata(filepath)

    if patterns:
        record["keyword_matches"] = search_file(filepath, patterns)
    else:
        record["keyword_matches"] = []

    return record


def run_scan(args: argparse.Namespace) -> dict:
    """Execute a full forensic scan and return structured results."""
    scan_path = Path(args.path).resolve()
    if not scan_path.exists():
        print(f"Error: Path not found: {scan_path}", file=sys.stderr)
        sys.exit(1)

    scan_time = datetime.now()
    case_name = args.case_name or scan_path.name
    case_dir, case_id = create_case_folder(
        base_dir=Path.cwd(),
        case_name=case_name,
        timestamp=scan_time,
    )

    keywords = load_keywords(args.keywords, args.keywords_file)
    patterns = compile_patterns(keywords, use_regex=not args.literal_keywords) if keywords else None

    files = _collect_files(scan_path, recurse=not args.no_recurse, type_filter=args.type)
    if not files:
        print(f"Warning: No files found at {scan_path}", file=sys.stderr)

    print(f"ForensicScanner v{VERSION}")
    print(f"Case ID:    {case_id}")
    print(f"Scanning:   {scan_path} ({len(files)} file(s))")
    if keywords:
        print(f"Keywords:   {', '.join(keywords)}")
    print()

    file_records = []
    for i, filepath in enumerate(files, 1):
        print(f"  [{i}/{len(files)}] {filepath.name}")
        file_records.append(scan_file(filepath, patterns))

    duplicate_groups = find_duplicates(file_records)

    results = {
        "case": {
            "case_id": case_id,
            "investigator": args.investigator,
            "scan_path": str(scan_path),
            "generated_at": scan_time.isoformat(),
            "file_count": len(file_records),
            "keywords": keywords,
            "type_filter": args.type,
            "recurse": not args.no_recurse,
        },
        "files": file_records,
        "duplicates": duplicate_groups,
        "summary": {
            "total_files": len(file_records),
            "gps_hits": sum(
                1 for r in file_records
                if r.get("exif") and isinstance(r.get("exif", {}).get("GPS"), dict)
            ),
            "signature_mismatches": sum(
                1 for r in file_records if r.get("signature", {}).get("mismatch")
            ),
            "keyword_hit_files": sum(1 for r in file_records if r.get("keyword_matches")),
            "duplicate_groups": len(duplicate_groups),
        },
    }

    # JSON export for interoperability with other tools.
    json_path = export_json(case_dir, results)
    print(f"\nJSON saved:  {json_path}")

    report_name = args.output or default_report_name(scan_time)
    report_path = case_dir / report_name
    generate_report(results, report_path)
    print(f"Report saved: {report_path}")

    # Print quick summary to terminal.
    print(f"\n{'=' * 50}")
    print(f"Scan complete — {len(file_records)} files analyzed")
    print(f"  GPS hits:            {results['summary']['gps_hits']}")
    print(f"  Signature mismatches:{results['summary']['signature_mismatches']}")
    print(f"  Keyword hit files:   {results['summary']['keyword_hit_files']}")
    print(f"  Duplicate groups:    {results['summary']['duplicate_groups']}")
    print(f"{'=' * 50}")

    return results


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    run_scan(args)


if __name__ == "__main__":
    main()
