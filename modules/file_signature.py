"""File signature (magic byte) verification against declared extensions.

Attackers often rename files to hide their true type — e.g. malware.zip renamed
to photo.jpg. Comparing the first bytes of a file against known signatures is a
classic forensic red flag for steganography, polyglot files, and evasion.
"""

from __future__ import annotations

from pathlib import Path

# Known magic-byte signatures mapped to expected extensions.
# Multiple extensions may share a signature (e.g. JPEG variants).
SIGNATURES: list[tuple[bytes, set[str], str]] = [
    (b"\x89PNG\r\n\x1a\n", {".png"}, "PNG image"),
    (b"\xff\xd8\xff", {".jpg", ".jpeg", ".jpe"}, "JPEG image"),
    (b"GIF87a", {".gif"}, "GIF image"),
    (b"GIF89a", {".gif"}, "GIF image"),
    (b"%PDF", {".pdf"}, "PDF document"),
    (b"PK\x03\x04", {".zip", ".docx", ".xlsx", ".pptx", ".jar"}, "ZIP archive"),
    (b"\x1f\x8b", {".gz", ".gzip"}, "GZIP archive"),
    (b"RIFF", {".wav", ".avi", ".webp"}, "RIFF container"),
    (b"\x00\x00\x00\x18ftyp", {".mp4", ".m4v", ".mov"}, "MP4/MOV video"),
    (b"\x00\x00\x00\x1cftyp", {".mp4", ".m4v", ".mov"}, "MP4/MOV video"),
    (b"\x00\x00\x00\x20ftyp", {".mp4", ".m4v", ".mov"}, "MP4/MOV video"),
    (b"ID3", {".mp3"}, "MP3 audio"),
    (b"\xff\xfb", {".mp3"}, "MP3 audio"),
    (b"\xff\xf3", {".mp3"}, "MP3 audio"),
    (b"\xff\xf2", {".mp3"}, "MP3 audio"),
    (b"BM", {".bmp"}, "BMP image"),
    (b"\x7fELF", {".elf", ".so"}, "ELF binary"),
    (b"MZ", {".exe", ".dll"}, "Windows executable"),
    (b"\x50\x4b\x03\x04", {".zip", ".docx", ".xlsx", ".pptx"}, "ZIP archive"),
]

# Extensions with no reliable magic bytes — mismatch checks are skipped.
_AMBIGUOUS_EXTENSIONS = {
    ".txt", ".csv", ".json", ".log", ".html", ".htm", ".py", ".md",
    ".xml", ".yaml", ".yml", ".ini", ".cfg", ".conf",
}


def _read_header(filepath: Path, length: int = 32) -> bytes:
    with filepath.open("rb") as handle:
        return handle.read(length)


def _detect_type(header: bytes) -> tuple[str | None, set[str]]:
    """Return human-readable detected type and matching extensions."""
    # MP4/MOV: size box then 'ftyp' at offset 4
    if len(header) >= 12 and header[4:8] == b"ftyp":
        return "MP4/MOV video", {".mp4", ".m4v", ".mov"}

    for signature, extensions, label in SIGNATURES:
        if header.startswith(signature):
            return label, extensions
    return None, set()


def verify_signature(filepath: Path) -> dict:
    """Compare file header magic bytes against its extension."""
    extension = filepath.suffix.lower()
    header = _read_header(filepath)
    detected_label, matching_extensions = _detect_type(header)

    if extension in _AMBIGUOUS_EXTENSIONS:
        return {
            "checked": False,
            "extension": extension,
            "detected_type": detected_label,
            "mismatch": False,
            "note": "Text-based extension — signature check skipped",
        }

    if detected_label is None:
        return {
            "checked": True,
            "extension": extension,
            "detected_type": None,
            "mismatch": False,
            "note": "Unknown signature — cannot verify",
        }

    mismatch = extension not in matching_extensions
    return {
        "checked": True,
        "extension": extension,
        "detected_type": detected_label,
        "expected_extensions": sorted(matching_extensions),
        "mismatch": mismatch,
        "note": (
            f"Extension {extension} does not match detected {detected_label}"
            if mismatch
            else "Signature matches extension"
        ),
    }
