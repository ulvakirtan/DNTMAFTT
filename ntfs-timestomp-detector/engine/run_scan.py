"""CLI worker entry point.

Scaling note for multi-GB NTFS volumes:
- Current pure-Python parsers keep `mft_records` and `usn_by_entry` in RAM for fast
  single-node deployment with zero external dependencies.
- For multi-GB `$MFT` / `$UsnJrnl:$J` images (>512 MB RSS), replace the in-memory
  list in `parsers/mft_parser.py` with streaming `dissect.ntfs` iteration backed by
  a DuckDB/SQLite staging table keyed by `entry_number`, then evaluate rules R1-R7
  via SQL joins or chunked record batches.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from pathlib import Path
from typing import Any

# Allow running directly as `python engine/run_scan.py`
_ENGINE_DIR = Path(__file__).resolve().parent
if str(_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ENGINE_DIR))

from detect_type import detect_file_type
from models import LogFileData, MftRecord, UsnEvent, ns_to_iso, sha256_file
from parsers.csv_adapter import parse_logfile_csv, parse_mft_csv, parse_usn_csv
from parsers.logfile_parser import parse_logfile_raw
from parsers.mft_parser import parse_mft_raw
from parsers.usn_parser import parse_usn_raw
from report_builder import write_outputs
from rules import evaluate_all, evaluate_usn_only

ENGINE_VERSION = "0.1.0"
_RSS_WARN_MB = 512.0


def _get_peak_rss_mb() -> float | None:
    """Best-effort peak RSS memory in MiB without third-party dependencies."""
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(counters)
            handle = ctypes.windll.kernel32.GetCurrentProcess()
            if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return counters.PeakWorkingSetSize / (1024 * 1024)
        except Exception:
            return None
        return None
    try:
        import resource

        ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # macOS reports bytes, Linux reports KiB
        return (ru / (1024 * 1024)) if sys.platform == "darwin" else (ru / 1024.0)
    except Exception:
        return None


def _emit_progress(enabled: bool, stage: str, percent: int, message: str) -> None:
    if enabled:
        print(json.dumps({"type": "progress", "stage": stage, "percent": percent, "message": message}), flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="NTFS Timestamp Manipulation Detection Engine (Option A)")
    parser.add_argument("--inputs", nargs="+", required=True, help="One or more NTFS artifact or CSV files")
    parser.add_argument("--out-dir", required=True, help="Directory to write results.json, findings.csv, report.html, manifest.json")
    parser.add_argument("--job-id", default=str(uuid.uuid4()), help="Scan job identifier")
    parser.add_argument("--progress-json", action="store_true", help="Print JSON progress events to stdout")
    parser.add_argument(
        "--max-findings",
        type=int,
        default=50000,
        help="Cap emitted findings list (0 = unlimited; default: 50000). Summary counts always reflect all evaluated records.",
    )
    args = parser.parse_args()

    t0 = time.perf_counter()
    out_dir = Path(args.out_dir)

    input_meta: list[dict[str, Any]] = []
    mft_records: list[MftRecord] = []
    usn_by_entry: dict[int, list[UsnEvent]] = {}
    usn_meta: dict[str, Any] | None = None
    logfile: LogFileData | None = None
    coverage_notes: list[str] = []

    _emit_progress(args.progress_json, "hashing", 10, "Computing SHA-256 baseline hashes")

    for raw_path in args.inputs:
        p = Path(raw_path)
        if not p.is_file():
            coverage_notes.append(f"Missing input ignored: {p.name}")
            continue
        file_hash = sha256_file(p)
        detected = detect_file_type(p)
        input_meta.append({
            "originalName": p.name,
            "detectedType": detected,
            "sizeBytes": p.stat().st_size,
            "sha256": file_hash,
        })

        _emit_progress(args.progress_json, "parsing", 35, f"Parsing {p.name} ({detected})")

        if detected == "mft_raw":
            recs, _ = parse_mft_raw(p)
            mft_records.extend(recs)
        elif detected == "mft_csv":
            recs, _ = parse_mft_csv(p)
            mft_records.extend(recs)
        elif detected == "usn_raw":
            ev_map, meta = parse_usn_raw(p)
            for k, v in ev_map.items():
                usn_by_entry.setdefault(k, []).extend(v)
            usn_meta = meta
        elif detected == "usn_csv":
            ev_map, meta = parse_usn_csv(p)
            for k, v in ev_map.items():
                usn_by_entry.setdefault(k, []).extend(v)
            usn_meta = meta
        elif detected == "logfile_raw":
            logfile = parse_logfile_raw(p)
            coverage_notes.extend(logfile.notes)
        elif detected == "logfile_csv":
            logfile = parse_logfile_csv(p)
        else:
            coverage_notes.append(f"Unrecognised format skipped: {p.name}")

    has_mft = bool(mft_records)
    has_usn = bool(usn_by_entry)
    has_log_events = bool(logfile and logfile.source_mode == "csv_events" and logfile.events_by_entry)

    if not has_mft and not has_usn and not (logfile and logfile.valid_rcrd_pages):
        err = {
            "error": "No supported NTFS artifacts detected. Supply a raw $MFT, $UsnJrnl:$J, $LogFile, or compatible CSV.",
            "inputs": input_meta,
        }
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "error.json").write_text(json.dumps(err, indent=2), encoding="utf-8")
        print(json.dumps(err), file=sys.stderr, flush=True)
        return 2

    _emit_progress(args.progress_json, "analyzing", 70, "Running correlation rules and benign filters")

    if has_mft and has_usn and has_log_events:
        coverage = "full_multi_artifact"
        findings, summary = evaluate_all(mft_records, usn_by_entry, usn_meta, logfile)
    elif has_mft and has_usn:
        coverage = "partial_mft_usn"
        coverage_notes.append("R6 ($LogFile rewrite check) skipped because parsed $LogFile redo/undo events were not provided.")
        findings, summary = evaluate_all(mft_records, usn_by_entry, usn_meta, logfile)
    elif has_mft:
        coverage = "partial_mft_only"
        coverage_notes.append("Cross-artifact USN checks (R4/R5) skipped because $UsnJrnl:$J was not provided.")
        if not has_log_events:
            coverage_notes.append("R6 ($LogFile rewrite check) skipped because parsed $LogFile events were not provided.")
        findings, summary = evaluate_all(mft_records, usn_by_entry, usn_meta, logfile)
    elif has_usn:
        coverage = "partial_usn_only"
        coverage_notes.append("$MFT was not provided; only USN BASIC_INFO_CHANGE and sequence-rollback heuristics ran.")
        findings, summary = evaluate_usn_only(usn_by_entry)
    else:
        coverage = "partial_logfile_header_only"
        findings = []
        summary = {"totalRecords": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "clean": 0}

    total_findings_count = len(findings)
    if args.max_findings and args.max_findings > 0 and total_findings_count > args.max_findings:
        findings = findings[: args.max_findings]
        coverage_notes.append(
            f"Findings output capped at {args.max_findings} of {total_findings_count} (summary counts reflect all records)."
        )

    peak_rss_mb = _get_peak_rss_mb()
    if peak_rss_mb is not None and peak_rss_mb >= _RSS_WARN_MB:
        print(
            f"[warning] Peak RSS reached {peak_rss_mb:.1f} MiB (consider dissect.ntfs or DuckDB streaming for multi-GB volumes).",
            file=sys.stderr,
            flush=True,
        )

    processing_ms = int((time.perf_counter() - t0) * 1000)

    payload: dict[str, Any] = {
        "jobId": args.job_id,
        "engineVersion": ENGINE_VERSION,
        "status": "completed",
        "mitreTag": "T1070.006",
        "coverage": coverage,
        "coverageNotes": coverage_notes,
        "files": input_meta,
        "usnWindow": {
            "earliest": ns_to_iso(usn_meta.get("earliest_ns")) if usn_meta else None,
            "latest": ns_to_iso(usn_meta.get("latest_ns")) if usn_meta else None,
            "totalEvents": usn_meta.get("total_events") if usn_meta else 0,
        },
        "logfileStats": {
            "mode": logfile.source_mode,
            "pageCount": logfile.page_count,
            "validRcrdPages": logfile.valid_rcrd_pages,
            "hasRstr": logfile.has_rstr,
            "minLsn": logfile.min_lsn,
            "maxLsn": logfile.max_lsn,
        } if logfile else None,
        "summary": summary,
        "findingsCount": total_findings_count,
        "processingMs": processing_ms,
        "findings": [f.to_dict() for f in findings],
    }

    _emit_progress(args.progress_json, "reporting", 90, "Writing JSON, CSV, HTML, and SHA-256 manifest")
    paths = write_outputs(out_dir, payload, findings, input_meta)
    _emit_progress(args.progress_json, "completed", 100, f"Done in {processing_ms} ms ({len(findings)} findings)")
    if not args.progress_json:
        print(json.dumps({"status": "completed", "jobId": args.job_id, "summary": summary, "outputs": paths}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())