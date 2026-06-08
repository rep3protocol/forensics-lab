"""Cryptographic hashing for chain-of-custody integrity verification.

In digital forensics, hashing proves a file has not been altered since collection.
MD5 is widely recognized in court; SHA-256 provides stronger collision resistance.
Both are computed so results can be compared against industry-standard tools.
"""

from __future__ import annotations

import hashlib
from pathlib import Path


def hash_file(filepath: Path, chunk_size: int = 65536) -> dict[str, str]:
    """Compute MD5 and SHA-256 digests for a single file.

    Files are read in chunks so large evidence files do not exhaust memory.
    """
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()

    with filepath.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            md5.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha256": sha256.hexdigest(),
    }
