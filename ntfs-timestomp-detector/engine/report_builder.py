"""Results, findings, offline report, and manifest output builder."""
from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

from models import Finding, sha256_file

_SEV_COLORS = {
    "Critical": "#b91c1c",
    "High": "#c2410c",
    "Medium": "#b45309",
    "Low": "#0369a1",
    "Clean": "#15803d",
}


def _csv_safe(value: Any) -> Any:
    """Neutralize spreadsheet formula injection by prefixing risky leading chars with a single quote."""
    if not isinstance(value, str) or not value:
        return value
    if value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def write_outputs(
    out_dir: Path,
    payload: dict[str, Any],
    findings: list[Finding],
    input_files: list[dict[str, Any]],
) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "results.json"
    csv_path = out_dir / "findings.csv"
    html_path = out_dir / "report.html"
    manifest_path = out_dir / "manifest.json"

    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow([
            "EntryRef", "Severity", "Score", "FileName", "FilePath",
            "SI_Created", "FN_Created", "SI_Modified", "FN_Modified",
            "RulesTriggered", "CoverageNotes",
        ])
        for f in findings:
            rules_str = " | ".join(f"{r['id']}({r['weight']:+d}): {r['detail']}" for r in f.rules_triggered)
            writer.writerow([
                _csv_safe(f.entry_ref),
                _csv_safe(f.severity),
                f.score,
                _csv_safe(f.file_name),
                _csv_safe(f.file_path),
                _csv_safe(f.si_created or ""),
                _csv_safe(f.fn_created or ""),
                _csv_safe(f.si_modified or ""),
                _csv_safe(f.fn_modified or ""),
                _csv_safe(rules_str),
                _csv_safe(",".join(f.coverage_notes)),
            ])

    html_path.write_text(_render_html(payload, findings), encoding="utf-8")

    manifest = {
        "schemaVersion": "1.0",
        "tool": "ntfs-timestomp-engine",
        "toolVersion": payload.get("engineVersion", "0.1.0"),
        "mitreTag": payload.get("mitreTag", "T1070.006"),
        "generatedAtUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "inputs": input_files,
        "outputs": {
            "results.json": sha256_file(json_path),
            "findings.csv": sha256_file(csv_path),
            "report.html": sha256_file(html_path),
        },
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return {
        "json": str(json_path),
        "csv": str(csv_path),
        "html": str(html_path),
        "manifest": str(manifest_path),
    }


def _render_html(payload: dict[str, Any], findings: list[Finding]) -> str:
    s = payload["summary"]
    rows_html = []
    for f in findings:
        color = _SEV_COLORS.get(f.severity, "#334155")
        rules_html = "<br>".join(
            f"<code>{escape(r['id'])}</code> ({r['weight']:+d}) {escape(r['detail'])}"
            for r in f.rules_triggered
        )
        rows_html.append(
            f"<tr>"
            f"<td><span class='badge' style='background:{color}'>{escape(f.severity)} ({f.score})</span></td>"
            f"<td><code>{escape(f.entry_ref)}</code></td>"
            f"<td><strong>{escape(f.file_name)}</strong><br><small>{escape(f.file_path)}</small></td>"
            f"<td><code>{escape(f.si_created or '—')}</code></td>"
            f"<td><code>{escape(f.fn_created or '—')}</code></td>"
            f"<td>{rules_html}</td>"
            f"</tr>"
        )
    notes_html = "".join(f"<li>{escape(n)}</li>" for n in payload.get("coverageNotes", []))
    table_body = "\n".join(rows_html) if rows_html else "<tr><td colspan='6'>No suspicious findings above threshold.</td></tr>"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>NTFS Timestomp Report — {escape(payload['jobId'])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 24px; color: #0f172a; background: #f8fafc; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 12px; margin: 16px 0; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; }}
  .card .num {{ font-size: 24px; font-weight: 700; }}
  .note {{ background: #fffbeb; border: 1px solid #fde68a; border-radius: 8px; padding: 10px 14px; margin: 12px 0; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; font-size: 13px; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 8px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  .badge {{ color: #fff; padding: 2px 8px; border-radius: 999px; font-weight: 600; font-size: 12px; white-space: nowrap; }}
  code {{ font-size: 12px; background: #f1f5f9; padding: 1px 4px; border-radius: 4px; }}
</style>
</head>
<body>
  <h1>NTFS Timestamp Manipulation Report</h1>
  <p>Job ID: <code>{escape(payload['jobId'])}</code> · Coverage: <strong>{escape(payload['coverage'])}</strong> · MITRE: <code>{escape(payload['mitreTag'])}</code> · Runtime: {payload['processingMs']} ms</p>
  <div class="cards">
    <div class="card"><div>Total Records</div><div class="num">{s['totalRecords']}</div></div>
    <div class="card"><div>Critical</div><div class="num" style="color:#b91c1c">{s['critical']}</div></div>
    <div class="card"><div>High</div><div class="num" style="color:#c2410c">{s['high']}</div></div>
    <div class="card"><div>Medium</div><div class="num" style="color:#b45309">{s['medium']}</div></div>
    <div class="card"><div>Low</div><div class="num" style="color:#0369a1">{s['low']}</div></div>
    <div class="card"><div>Clean</div><div class="num" style="color:#15803d">{s['clean']}</div></div>
  </div>
  {f"<div class='note'><strong>Coverage notes:</strong><ul>{notes_html}</ul></div>" if notes_html else ""}
  <table>
    <thead><tr><th>Severity</th><th>MFT Ref</th><th>File & Path</th><th>$SI Created (UTC)</th><th>$FN Created (UTC)</th><th>Triggered Rules</th></tr></thead>
    <tbody>{table_body}</tbody>
  </table>
</body>
</html>"""