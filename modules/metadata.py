"""Metadata extraction from images (EXIF) and PDF documents.

EXIF data can place a photo at a GPS coordinate or reveal the device used —
critical for establishing where and when evidence was captured. PDF metadata
often contains author names, creation tools, and edit history useful for
attribution and timeline reconstruction.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from PIL import Image
from PIL.ExifTags import GPSTAGS, TAGS
from pypdf import PdfReader


def _convert_gps_to_decimal(gps_coords, ref: str) -> float | None:
    """Convert EXIF GPS DMS coordinates to decimal degrees."""
    try:
        degrees = float(gps_coords[0])
        minutes = float(gps_coords[1])
        seconds = float(gps_coords[2])
        decimal = degrees + (minutes / 60.0) + (seconds / 3600.0)
        if ref in ("S", "W"):
            decimal = -decimal
        return decimal
    except (TypeError, ValueError, IndexError, ZeroDivisionError):
        return None


def _extract_gps(gps_info: dict) -> dict | None:
    if not gps_info:
        return None

    lat = lon = None
    if 1 in gps_info and 2 in gps_info:
        lat = _convert_gps_to_decimal(gps_info[2], gps_info.get(1, "N"))
    if 3 in gps_info and 4 in gps_info:
        lon = _convert_gps_to_decimal(gps_info[4], gps_info.get(3, "E"))

    if lat is None or lon is None:
        return None

    result = {"latitude": lat, "longitude": lon}
    if 6 in gps_info:
        try:
            result["altitude"] = float(gps_info[6])
        except (TypeError, ValueError):
            pass
    return result


def extract_exif(filepath: Path) -> dict | None:
    """Extract EXIF metadata from an image file."""
    try:
        with Image.open(filepath) as img:
            exif_raw = img.getexif()
            if not exif_raw:
                return None

            exif: dict = {}
            for tag_id, value in exif_raw.items():
                tag = TAGS.get(tag_id, tag_id)
                if isinstance(value, bytes):
                    try:
                        value = value.decode("utf-8", errors="replace")
                    except Exception:
                        value = repr(value)
                exif[str(tag)] = str(value)

            gps_ifd = exif_raw.get_ifd(0x8825)
            if gps_ifd:
                gps_named = {GPSTAGS.get(k, k): v for k, v in gps_ifd.items()}
                gps = _extract_gps(gps_ifd)
                if gps:
                    exif["GPS"] = gps
                    exif["GPS_raw"] = {str(k): str(v) for k, v in gps_named.items()}

            return exif
    except Exception as exc:
        return {"error": str(exc)}


def extract_pdf_metadata(filepath: Path) -> dict | None:
    """Extract metadata from a PDF document."""
    try:
        reader = PdfReader(str(filepath))
        meta = reader.metadata
        if not meta:
            return {"page_count": len(reader.pages)}

        result = {
            "page_count": len(reader.pages),
            "title": meta.title,
            "author": meta.author,
            "subject": meta.subject,
            "creator": meta.creator,
            "producer": meta.producer,
            "creation_date": str(meta.creation_date) if meta.creation_date else None,
            "modification_date": str(meta.modification_date) if meta.modification_date else None,
        }
        return {k: v for k, v in result.items() if v is not None}
    except Exception as exc:
        return {"error": str(exc)}


def classify_file_type(filepath: Path) -> str:
    """Return a category label used for filtering and report badges."""
    suffix = filepath.suffix.lower()
    image_ext = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff", ".tif", ".webp", ".heic"}
    video_ext = {".mp4", ".avi", ".mov", ".mkv", ".wmv", ".flv", ".webm", ".m4v"}
    pdf_ext = {".pdf"}

    if suffix in image_ext:
        return "image"
    if suffix in video_ext:
        return "video"
    if suffix in pdf_ext:
        return "pdf"
    return "other"
