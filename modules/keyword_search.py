"""Content keyword and regex search across text-based evidence files.

Keyword hits help investigators quickly locate relevant communications, config
entries, or code without manually opening every file. Context snippets preserve
surrounding text so matches can be evaluated in situ — important for court reports.
"""

from __future__ import annotations

import re
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

# Extensions we attempt to read as text; binary files are skipped gracefully.
SEARCHABLE_EXTENSIONS = {".txt", ".csv", ".json", ".log", ".html", ".htm", ".py", ".docx"}

CONTEXT_CHARS = 80


def load_keywords(keywords_arg: str | None, keywords_file: str | None) -> list[str]:
    """Parse keywords from a comma-separated string and/or a line-delimited file."""
    keywords: list[str] = []

    if keywords_arg:
        keywords.extend(k.strip() for k in keywords_arg.split(",") if k.strip())

    if keywords_file:
        path = Path(keywords_file)
        if path.is_file():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    keywords.append(line)

    # Preserve order while removing duplicates.
    seen: set[str] = set()
    unique: list[str] = []
    for kw in keywords:
        if kw.lower() not in seen:
            seen.add(kw.lower())
            unique.append(kw)
    return unique


def _extract_docx_text(filepath: Path) -> str | None:
    """Extract plain text from .docx without extra dependencies (docx is a ZIP)."""
    try:
        with zipfile.ZipFile(filepath) as zf:
            xml_bytes = zf.read("word/document.xml")
        root = ET.fromstring(xml_bytes)
        ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
        paragraphs = []
        for node in root.iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t"):
            if node.text:
                paragraphs.append(node.text)
        return "\n".join(paragraphs)
    except Exception:
        return None


def _read_searchable_content(filepath: Path) -> str | None:
    """Read file content for keyword scanning; return None if unreadable."""
    suffix = filepath.suffix.lower()

    if suffix not in SEARCHABLE_EXTENSIONS:
        return None

    if suffix == ".docx":
        return _extract_docx_text(filepath)

    try:
        return filepath.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeDecodeError):
        return None


def _build_context(text: str, start: int, end: int) -> str:
    """Return a snippet with ellipsis showing text around a match."""
    ctx_start = max(0, start - CONTEXT_CHARS)
    ctx_end = min(len(text), end + CONTEXT_CHARS)
    prefix = "..." if ctx_start > 0 else ""
    suffix = "..." if ctx_end < len(text) else ""
    return f"{prefix}{text[ctx_start:ctx_end]}{suffix}"


def search_file(filepath: Path, patterns: list[re.Pattern[str]]) -> list[dict]:
    """Search a single file for all compiled patterns; return match records."""
    content = _read_searchable_content(filepath)
    if content is None:
        return []

    matches: list[dict] = []
    for pattern in patterns:
        for match in pattern.finditer(content):
            matches.append({
                "keyword": pattern.pattern,
                "match": match.group(0),
                "position": match.start(),
                "context": _build_context(content, match.start(), match.end()),
            })
    return matches


def compile_patterns(keywords: list[str], use_regex: bool = True) -> list[re.Pattern[str]]:
    """Compile keyword list into regex patterns (literal or regex mode)."""
    patterns: list[re.Pattern[str]] = []
    for kw in keywords:
        try:
            if use_regex:
                patterns.append(re.compile(kw, re.IGNORECASE))
            else:
                patterns.append(re.compile(re.escape(kw), re.IGNORECASE))
        except re.error:
            # Fall back to literal match if regex is invalid.
            patterns.append(re.compile(re.escape(kw), re.IGNORECASE))
    return patterns
