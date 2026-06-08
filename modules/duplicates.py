"""Duplicate file detection via SHA-256 hash grouping.

Identical files share the same hash regardless of filename or location.
Finding duplicates helps investigators spot copied evidence, redundant backups,
or files deliberately renamed to evade keyword searches.
"""

from __future__ import annotations

from collections import defaultdict


def find_duplicates(file_records: list[dict]) -> list[dict]:
    """Group files by SHA-256 and return groups with more than one member."""
    hash_map: dict[str, list[dict]] = defaultdict(list)

    for record in file_records:
        sha = record.get("hashes", {}).get("sha256")
        if sha:
            hash_map[sha].append({
                "path": record["path"],
                "filename": record["filename"],
                "size": record.get("size"),
            })

    duplicates = []
    for sha256, members in hash_map.items():
        if len(members) > 1:
            duplicates.append({
                "sha256": sha256,
                "count": len(members),
                "files": members,
            })

    duplicates.sort(key=lambda d: d["count"], reverse=True)
    return duplicates
