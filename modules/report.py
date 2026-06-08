"""HTML evidence report generation with timeline and alert sections.

Reports follow a dark, professional forensics aesthetic. GPS hits are surfaced
at the top because geolocation evidence is often the highest-priority finding
in image-based investigations.
"""

from __future__ import annotations

import html
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

# GitHub dark palette — familiar to investigators who use developer tooling.
BG = "#0d1117"
TEXT = "#c9d1d9"
ACCENT = "#58a6ff"
BORDER = "#30363d"
GREEN = "#3fb950"
RED = "#f85149"
YELLOW = "#d29922"
GRAY = "#8b949e"
MONO = "'SF Mono', Consolas, monospace"

BADGE_COLORS = {
    "image": ("#1f3d5c", ACCENT),
    "pdf": ("#3d1f1f", RED),
    "video": ("#3d3a1f", YELLOW),
    "other": ("#21262d", GRAY),
}

# Files modified within this window (seconds) are flagged as suspicious clusters.
CLUSTER_WINDOW_SECONDS = 120


def _esc(value) -> str:
    return html.escape(str(value)) if value is not None else ""


def _badge(file_type: str) -> str:
    bg, fg = BADGE_COLORS.get(file_type, BADGE_COLORS["other"])
    label = file_type.upper()
    return (
        f'<span class="badge" style="background:{bg};color:{fg};'
        f'border:1px solid {fg}33">{label}</span>'
    )


def _format_size(size: int | None) -> str:
    if size is None:
        return "—"
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}" if unit != "B" else f"{size} B"
        size /= 1024
    return f"{size:.1f} TB"


def _collect_gps_hits(file_records: list[dict]) -> list[dict]:
    hits = []
    for record in file_records:
        exif = record.get("exif")
        if exif and isinstance(exif.get("GPS"), dict):
            gps = exif["GPS"]
            hits.append({
                "path": record["path"],
                "latitude": gps.get("latitude"),
                "longitude": gps.get("longitude"),
                "altitude": gps.get("altitude"),
            })
    return hits


def _build_timeline(file_records: list[dict]) -> tuple[list[dict], list[dict]]:
    """Group files by modified date and detect suspicious time clusters."""
    by_day: dict[str, list[dict]] = defaultdict(list)

    for record in file_records:
        modified = record.get("timestamps", {}).get("modified")
        if not modified:
            continue
        try:
            dt = datetime.fromisoformat(modified)
        except (ValueError, TypeError):
            continue
        day_key = dt.strftime("%Y-%m-%d")
        by_day[day_key].append({**record, "_modified_dt": dt})

    timeline_days = []
    for day in sorted(by_day.keys(), reverse=True):
        entries = sorted(by_day[day], key=lambda r: r["_modified_dt"], reverse=True)
        timeline_days.append({
            "date": day,
            "count": len(entries),
            "files": entries,
        })

    # Detect clusters: groups of 3+ files modified within CLUSTER_WINDOW_SECONDS.
    clusters: list[dict] = []
    dated = []
    for record in file_records:
        modified = record.get("timestamps", {}).get("modified")
        if modified:
            try:
                dated.append((datetime.fromisoformat(modified), record))
            except (ValueError, TypeError):
                pass

    dated.sort(key=lambda x: x[0])
    i = 0
    while i < len(dated):
        window_start = dated[i][0]
        window_end = window_start + timedelta(seconds=CLUSTER_WINDOW_SECONDS)
        group = [dated[i]]
        j = i + 1
        while j < len(dated) and dated[j][0] <= window_end:
            group.append(dated[j])
            j += 1
        if len(group) >= 3:
            clusters.append({
                "window_start": window_start.isoformat(),
                "window_end": group[-1][0].isoformat(),
                "count": len(group),
                "files": [r["path"] for _, r in group],
            })
        i = j if j > i + 1 else i + 1

    return timeline_days, clusters


def _render_gps_section(hits: list[dict]) -> str:
    if not hits:
        return ""
    rows = ""
    for hit in hits:
        maps_url = (
            f"https://www.google.com/maps?q={hit['latitude']},{hit['longitude']}"
        )
        rows += f"""
        <tr>
            <td><code>{_esc(hit['path'])}</code></td>
            <td>{hit['latitude']:.6f}</td>
            <td>{hit['longitude']:.6f}</td>
            <td>{_esc(hit.get('altitude', '—'))}</td>
            <td><a href="{maps_url}" target="_blank">View on map</a></td>
        </tr>"""
    return f"""
    <section class="alert-section gps-alert">
        <h2>⚠ GPS Location Evidence ({len(hits)} file{'s' if len(hits) != 1 else ''})</h2>
        <p class="alert-note">EXIF geolocation data found — high-priority evidence for placing subjects at a location.</p>
        <table>
            <thead><tr><th>File</th><th>Latitude</th><th>Longitude</th><th>Alt (m)</th><th>Map</th></tr></thead>
            <tbody>{rows}</tbody>
        </table>
    </section>"""


def _render_signature_mismatches(records: list[dict]) -> str:
    mismatches = [
        r for r in records
        if r.get("signature", {}).get("mismatch")
    ]
    if not mismatches:
        return ""
    rows = ""
    for r in mismatches:
        sig = r["signature"]
        rows += f"""
        <tr>
            <td><code>{_esc(r['path'])}</code></td>
            <td>{_esc(sig.get('extension'))}</td>
            <td>{_esc(sig.get('detected_type'))}</td>
            <td>{_esc(sig.get('note'))}</td>
        </tr>"""
    return f"""
    <section class="alert-section mismatch-alert">
        <h2>🚩 File Signature Mismatches ({len(mismatches)})</h2>
        <p class="alert-note">Extension does not match file header — possible renamed or hidden file type.</p>
        <table>
            <thead><tr><th>File</th><th>Extension</th><th>Detected Type</th><th>Note</th></tr></thead>
            <tbody>{rows}</tbody>
        </table>
    </section>"""


def _render_keyword_hits(records: list[dict]) -> str:
    hits = [r for r in records if r.get("keyword_matches")]
    if not hits:
        return ""
    blocks = ""
    for r in hits:
        match_rows = ""
        for m in r["keyword_matches"]:
            match_rows += f"""
            <tr>
                <td><code>{_esc(m['keyword'])}</code></td>
                <td>{_esc(m['match'])}</td>
                <td><pre class="context">{_esc(m['context'])}</pre></td>
            </tr>"""
        blocks += f"""
        <div class="keyword-file">
            <h4><code>{_esc(r['path'])}</code> ({len(r['keyword_matches'])} hit{'s' if len(r['keyword_matches']) != 1 else ''})</h4>
            <table>
                <thead><tr><th>Pattern</th><th>Match</th><th>Context</th></tr></thead>
                <tbody>{match_rows}</tbody>
            </table>
        </div>"""
    total = sum(len(r["keyword_matches"]) for r in hits)
    return f"""
    <section>
        <h2>Keyword Search Results</h2>
        <p>{len(hits)} file(s) matched — {total} total hit(s)</p>
        {blocks}
    </section>"""


def _render_duplicates(duplicate_groups: list[dict]) -> str:
    if not duplicate_groups:
        return ""
    blocks = ""
    for group in duplicate_groups:
        file_list = "".join(
            f"<li><code>{_esc(f['path'])}</code> ({_format_size(f.get('size'))})</li>"
            for f in group["files"]
        )
        blocks += f"""
        <div class="dup-group">
            <h4>SHA-256: <code class="hash">{_esc(group['sha256'])}</code> — {group['count']} copies</h4>
            <ul>{file_list}</ul>
        </div>"""
    return f"""
    <section>
        <h2>Duplicate Files ({len(duplicate_groups)} groups)</h2>
        <p>Files grouped by identical SHA-256 hash — may indicate copies or renamed duplicates.</p>
        {blocks}
    </section>"""


def _render_timeline(timeline_days: list[dict], clusters: list[dict]) -> str:
    cluster_html = ""
    if clusters:
        cluster_items = ""
        for c in clusters:
            files = "".join(f"<li><code>{_esc(f)}</code></li>" for f in c["files"])
            cluster_items += f"""
            <div class="cluster-alert">
                <strong>{c['count']} files</strong> modified between
                <code>{_esc(c['window_start'])}</code> and
                <code>{_esc(c['window_end'])}</code>
                <ul>{files}</ul>
            </div>"""
        cluster_html = f"""
        <div class="timeline-clusters">
            <h3>Suspicious Time Clusters</h3>
            <p class="alert-note">3+ files modified within a {CLUSTER_WINDOW_SECONDS}-second window — may indicate automated activity or batch operations.</p>
            {cluster_items}
        </div>"""

    day_blocks = ""
    for day in timeline_days:
        entries = ""
        for r in day["files"]:
            dt = r["_modified_dt"]
            entries += f"""
            <div class="timeline-entry">
                <span class="timeline-time">{dt.strftime('%H:%M:%S')}</span>
                {_badge(r.get('file_type', 'other'))}
                <code>{_esc(r['filename'])}</code>
                <span class="timeline-path">{_esc(r['path'])}</span>
            </div>"""
        day_blocks += f"""
        <div class="timeline-day">
            <h3>{_esc(day['date'])} <span class="count">({day['count']} files)</span></h3>
            <div class="timeline-track">{entries}</div>
        </div>"""

    return f"""
    <section>
        <h2>Timeline View</h2>
        <p>Files organized by last-modified date. Clusters may reveal coordinated activity.</p>
        {cluster_html}
        {day_blocks}
    </section>"""


def _render_file_table(records: list[dict]) -> str:
    rows = ""
    for r in records:
        hashes = r.get("hashes", {})
        ts = r.get("timestamps", {})
        sig = r.get("signature", {})
        sig_flag = " ⚠ MISMATCH" if sig.get("mismatch") else ""
        kw_flag = f" 🔍 {len(r['keyword_matches'])} hit(s)" if r.get("keyword_matches") else ""
        rows += f"""
        <tr>
            <td>{_badge(r.get('file_type', 'other'))}</td>
            <td><code>{_esc(r['path'])}</code>{sig_flag}{kw_flag}</td>
            <td>{_format_size(r.get('size'))}</td>
            <td><code class="hash">{_esc(hashes.get('md5', ''))}</code></td>
            <td><code class="hash">{_esc(hashes.get('sha256', ''))}</code></td>
            <td>{_esc(ts.get('created', '—'))}</td>
            <td>{_esc(ts.get('modified', '—'))}</td>
            <td>{_esc(ts.get('accessed', '—'))}</td>
        </tr>"""
    return f"""
    <section>
        <h2>File Inventory ({len(records)} files)</h2>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Type</th><th>Path</th><th>Size</th>
                        <th>MD5</th><th>SHA-256</th>
                        <th>Created</th><th>Modified</th><th>Accessed</th>
                    </tr>
                </thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    </section>"""


def _render_metadata_details(records: list[dict]) -> str:
    """Render EXIF and PDF metadata for files that have it."""
    blocks = ""
    for r in records:
        exif = r.get("exif")
        pdf_meta = r.get("pdf_metadata")
        if not exif and not pdf_meta:
            continue
        detail = ""
        if exif:
            exif_rows = "".join(
                f"<tr><td>{_esc(k)}</td><td>{_esc(v)}</td></tr>"
                for k, v in exif.items()
                if k not in ("GPS", "GPS_raw")
            )
            gps_block = ""
            if isinstance(exif.get("GPS"), dict):
                gps = exif["GPS"]
                gps_block = f"<p><strong>GPS:</strong> {gps.get('latitude')}, {gps.get('longitude')}</p>"
            detail += f"<h4>EXIF</h4>{gps_block}<table><tbody>{exif_rows}</tbody></table>"
        if pdf_meta:
            pdf_rows = "".join(
                f"<tr><td>{_esc(k)}</td><td>{_esc(v)}</td></tr>"
                for k, v in pdf_meta.items()
            )
            detail += f"<h4>PDF Metadata</h4><table><tbody>{pdf_rows}</tbody></table>"
        blocks += f"""
        <div class="meta-block">
            <h3><code>{_esc(r['path'])}</code></h3>
            {detail}
        </div>"""
    if not blocks:
        return ""
    return f"""
    <section>
        <h2>Extracted Metadata</h2>
        {blocks}
    </section>"""


def generate_report(
    results: dict,
    output_path: Path,
) -> Path:
    """Build and write the full HTML forensic evidence report."""
    records = results.get("files", [])
    meta = results.get("case", {})
    gps_hits = _collect_gps_hits(records)
    timeline_days, clusters = _build_timeline(records)

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Forensic Report — {_esc(meta.get('case_id', 'Scan'))}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    background: {BG}; color: {TEXT};
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif;
    line-height: 1.6; padding: 2rem; max-width: 1400px; margin: 0 auto;
  }}
  h1 {{ color: {ACCENT}; font-size: 1.8rem; margin-bottom: 0.25rem; }}
  h2 {{ color: {ACCENT}; font-size: 1.3rem; margin: 2rem 0 1rem; border-bottom: 1px solid {BORDER}; padding-bottom: 0.5rem; }}
  h3 {{ color: {TEXT}; font-size: 1.05rem; margin: 1rem 0 0.5rem; }}
  h4 {{ color: {GRAY}; font-size: 0.95rem; margin: 0.75rem 0 0.25rem; }}
  .subtitle {{ color: {GRAY}; margin-bottom: 2rem; }}
  section {{ margin-bottom: 2rem; }}
  .alert-section {{
    background: #0d1117; border: 1px solid {GREEN}; border-radius: 8px;
    padding: 1.25rem; margin-bottom: 1.5rem;
  }}
  .gps-alert {{ border-color: {GREEN}; }}
  .gps-alert h2 {{ color: {GREEN}; border-color: {GREEN}44; }}
  .mismatch-alert {{ border-color: {RED}; }}
  .mismatch-alert h2 {{ color: {RED}; border-color: {RED}44; }}
  .alert-note {{ color: {GRAY}; font-size: 0.9rem; margin-bottom: 1rem; }}
  .badge {{
    display: inline-block; padding: 0.1rem 0.5rem; border-radius: 4px;
    font-size: 0.7rem; font-weight: 600; letter-spacing: 0.05em; margin-right: 0.5rem;
  }}
  code, .hash {{ font-family: {MONO}; font-size: 0.85rem; }}
  .hash {{ word-break: break-all; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
  th {{ background: #161b22; color: {ACCENT}; text-align: left; padding: 0.6rem 0.8rem; border-bottom: 2px solid {BORDER}; }}
  td {{ padding: 0.5rem 0.8rem; border-bottom: 1px solid {BORDER}; vertical-align: top; }}
  tr:hover td {{ background: #161b22; }}
  .table-wrap {{ overflow-x: auto; }}
  a {{ color: {ACCENT}; }}
  pre.context {{
    background: #161b22; padding: 0.5rem; border-radius: 4px;
    white-space: pre-wrap; word-break: break-word; font-family: {MONO}; font-size: 0.8rem;
  }}
  .meta-block {{
    background: #161b22; border: 1px solid {BORDER}; border-radius: 6px;
    padding: 1rem; margin-bottom: 1rem;
  }}
  .timeline-day {{ margin-bottom: 1.5rem; }}
  .timeline-day .count {{ color: {GRAY}; font-weight: normal; font-size: 0.9rem; }}
  .timeline-track {{
    border-left: 2px solid {ACCENT}; margin-left: 1rem; padding-left: 1rem;
  }}
  .timeline-entry {{
    padding: 0.4rem 0; border-bottom: 1px solid {BORDER}33;
    display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem;
  }}
  .timeline-time {{ font-family: {MONO}; color: {ACCENT}; min-width: 5rem; }}
  .timeline-path {{ color: {GRAY}; font-size: 0.8rem; width: 100%; padding-left: 6rem; }}
  .cluster-alert {{
    background: #2d1f00; border: 1px solid {YELLOW}; border-radius: 6px;
    padding: 0.75rem 1rem; margin-bottom: 0.75rem; font-size: 0.9rem;
  }}
  .cluster-alert ul {{ margin: 0.5rem 0 0 1.5rem; }}
  .dup-group, .keyword-file {{
    background: #161b22; border: 1px solid {BORDER}; border-radius: 6px;
    padding: 1rem; margin-bottom: 1rem;
  }}
  .summary-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 1rem; margin: 1.5rem 0;
  }}
  .summary-card {{
    background: #161b22; border: 1px solid {BORDER}; border-radius: 8px;
    padding: 1rem; text-align: center;
  }}
  .summary-card .num {{ font-size: 2rem; color: {ACCENT}; font-weight: 700; }}
  .summary-card .label {{ color: {GRAY}; font-size: 0.85rem; }}
  footer {{ margin-top: 3rem; padding-top: 1rem; border-top: 1px solid {BORDER}; color: {GRAY}; font-size: 0.8rem; }}
</style>
</head>
<body>
<header>
  <h1>Forensic Evidence Report</h1>
  <p class="subtitle">
    Case: <strong>{_esc(meta.get('case_id', 'N/A'))}</strong> &nbsp;|&nbsp;
    Investigator: <strong>{_esc(meta.get('investigator', 'N/A'))}</strong> &nbsp;|&nbsp;
    Scanned: <strong>{_esc(meta.get('scan_path', 'N/A'))}</strong> &nbsp;|&nbsp;
    Generated: <strong>{_esc(meta.get('generated_at', ''))}</strong>
  </p>
</header>

<div class="summary-grid">
  <div class="summary-card"><div class="num">{len(records)}</div><div class="label">Files Scanned</div></div>
  <div class="summary-card"><div class="num">{len(gps_hits)}</div><div class="label">GPS Hits</div></div>
  <div class="summary-card"><div class="num">{sum(1 for r in records if r.get('signature', {}).get('mismatch'))}</div><div class="label">Sig Mismatches</div></div>
  <div class="summary-card"><div class="num">{sum(1 for r in records if r.get('keyword_matches'))}</div><div class="label">Keyword Files</div></div>
  <div class="summary-card"><div class="num">{len(results.get('duplicates', []))}</div><div class="label">Duplicate Groups</div></div>
  <div class="summary-card"><div class="num">{len(clusters)}</div><div class="label">Time Clusters</div></div>
</div>

{_render_gps_section(gps_hits)}
{_render_signature_mismatches(records)}
{_render_keyword_hits(records)}
{_render_duplicates(results.get('duplicates', []))}
{_render_timeline(timeline_days, clusters)}
{_render_metadata_details(records)}
{_render_file_table(records)}

<footer>
  ForensicScanner v1 — Chain-of-custody hashes computed at scan time.
  MD5 and SHA-256 values verify file integrity for evidence handling.
</footer>
</body>
</html>"""

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html_content, encoding="utf-8")
    return output_path
