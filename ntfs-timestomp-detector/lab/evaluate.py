"""Ablation & threshold-calibration evaluation script for the NTFS Timestomp engine.

Compares three detection configurations on the exact same MFT/USN/LogFile inputs:
  A) Baseline 1 (R1 only):          $SI Created < $FN Created
  B) Baseline 2 (R1 + R2, no B1):   $SI Created or Modified < $FN Created (no benign filtering)
  C) Proposed Engine (Option A):    Full rules R1-R7 + B1 benign filtering

Outputs a Markdown comparison table, ablation_metrics.json, and ablation_report.csv.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
ENGINE_DIR = REPO_ROOT / "engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from detect_type import detect_file_type
from models import LogFileData, MftRecord, UsnEvent
from parsers.csv_adapter import parse_logfile_csv, parse_mft_csv, parse_usn_csv
from parsers.logfile_parser import parse_logfile_raw
from parsers.mft_parser import parse_mft_raw
from parsers.usn_parser import parse_usn_raw
from rules import TOLERANCE_NS, evaluate_all

_ATTACK_LABELS = {"attack", "timestomped", "positive", "malicious", "1", "true"}
_CLEAN_LABELS = {"clean", "benign", "negative", "0", "false"}


def _load_ground_truth(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        for raw in csv.DictReader(fh):
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items()}
            fname = row.get("file_name") or row.get("filename") or ""
            fpath = row.get("file_path") or row.get("filepath") or ""
            label_raw = (row.get("label") or "").lower()
            category = row.get("category") or row.get("scenario") or ""
            if label_raw in _ATTACK_LABELS:
                is_attack = True
            elif label_raw in _CLEAN_LABELS:
                is_attack = False
            else:
                continue
            key_name = fname.lower() if fname else Path(fpath).name.lower()
            if not key_name:
                continue
            rows.append({
                "file_name": fname or key_name,
                "key_name": key_name,
                "key_path": fpath.lower().replace("/", "\\"),
                "is_attack": is_attack,
                "category": category,
            })
    return rows


def _load_mft(path: Path) -> list[MftRecord]:
    detected = detect_file_type(path)
    if detected == "mft_raw":
        recs, _ = parse_mft_raw(path)
        return recs
    recs, _ = parse_mft_csv(path)
    return recs


def _load_usn(path: Path | None) -> tuple[dict[int, list[UsnEvent]], dict | None]:
    if path is None:
        return {}, None
    detected = detect_file_type(path)
    if detected == "usn_raw":
        return parse_usn_raw(path)
    return parse_usn_csv(path)


def _load_logfile(path: Path | None) -> LogFileData | None:
    if path is None:
        return None
    detected = detect_file_type(path)
    if detected == "logfile_raw":
        return parse_logfile_raw(path)
    return parse_logfile_csv(path)


def _score_metrics(truth: list[dict[str, Any]], predicted_keys: set[str], name: str, elapsed_ms: float, peak_mb: float) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    for item in truth:
        pred = (item["key_name"] in predicted_keys) or (item["key_path"] and item["key_path"] in predicted_keys)
        actual = item["is_attack"]
        if actual and pred:
            tp += 1
        elif not actual and pred:
            fp += 1
        elif not actual and not pred:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    return {
        "model": name,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "runtimeMs": round(elapsed_ms, 2),
        "peakRamMb": round(peak_mb, 3),
    }


def _keys_for_records(records: list[MftRecord]) -> set[str]:
    keys: set[str] = set()
    for rec in records:
        if rec.file_name:
            keys.add(rec.file_name.lower())
        if rec.full_path:
            keys.add(rec.full_path.lower().replace("/", "\\"))
    return keys


def _run_baseline_r1(mft_records: list[MftRecord]) -> tuple[set[str], float, float]:
    tracemalloc.start()
    t0 = time.perf_counter()
    hits = [
        rec for rec in mft_records
        if rec.si and rec.fn
        and rec.si.created_ns is not None and rec.fn.created_ns is not None
        and rec.si.created_ns + TOLERANCE_NS < rec.fn.created_ns
    ]
    elapsed_ms = (time.perf_counter() - t0) * 1000
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return _keys_for_records(hits), elapsed_ms, peak / (1024 * 1024)


def _run_baseline_r1_r2(mft_records: list[MftRecord]) -> tuple[set[str], float, float]:
    tracemalloc.start()
    t0 = time.perf_counter()
    hits = []
    for rec in mft_records:
        if not rec.si or not rec.fn or rec.fn.created_ns is None:
            continue
        r1 = rec.si.created_ns is not None and rec.si.created_ns + TOLERANCE_NS < rec.fn.created_ns
        r2 = rec.si.modified_ns is not None and rec.si.modified_ns + TOLERANCE_NS < rec.fn.created_ns
        if r1 or r2:
            hits.append(rec)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return _keys_for_records(hits), elapsed_ms, peak / (1024 * 1024)


def _run_proposed_engine(
    mft_records: list[MftRecord],
    usn_map: dict[int, list[UsnEvent]],
    usn_meta: dict | None,
    logfile: LogFileData | None,
    min_score: int,
):
    tracemalloc.start()
    t0 = time.perf_counter()
    findings, summary = evaluate_all(mft_records, usn_map, usn_meta, logfile)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    pred_keys: set[str] = set()
    for f in findings:
        if f.score >= min_score:
            if f.file_name:
                pred_keys.add(f.file_name.lower())
            if f.file_path:
                pred_keys.add(f.file_path.lower().replace("/", "\\"))
    return findings, summary, pred_keys, elapsed_ms, peak / (1024 * 1024)


def _print_markdown_table(results: list[dict[str, Any]]) -> None:
    print("\n| Configuration | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Runtime (ms) | Peak RAM (MB) |")
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for r in results:
        print(
            f"| {r['model']} | {r['tp']} | {r['fp']} | {r['tn']} | {r['fn']} | "
            f"{r['precision']:.3f} | {r['recall']:.3f} | {r['f1']:.3f} | {r['fpr']:.3f} | "
            f"{r['runtimeMs']:.2f} | {r['peakRamMb']:.3f} |"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Ablation evaluation for NTFS Timestamp Manipulation Detection")
    parser.add_argument("--mft", required=True, help="Path to raw $MFT or MFTECmd/custom MFT CSV")
    parser.add_argument("--usn", default=None, help="Optional path to raw $UsnJrnl:$J or USN CSV")
    parser.add_argument("--logfile", default=None, help="Optional path to raw $LogFile or LogFile CSV")
    parser.add_argument("--ground-truth", required=True, help="Path to ground_truth.csv")
    parser.add_argument("--out-dir", default=str(Path(__file__).resolve().parent / "eval_out"), help="Output directory")
    parser.add_argument("--min-score", type=int, default=40, help="Score threshold for Proposed Engine (default: 40)")
    parser.add_argument("--threshold-sweep", action="store_true", help="Sweep cutoffs 20..70 (step 10)")
    args = parser.parse_args()

    truth = _load_ground_truth(Path(args.ground_truth))
    mft_records = _load_mft(Path(args.mft))
    usn_map, usn_meta = _load_usn(Path(args.usn) if args.usn else None)
    logfile = _load_logfile(Path(args.logfile) if args.logfile else None)

    b1_keys, b1_ms, b1_mb = _run_baseline_r1(mft_records)
    b2_keys, b2_ms, b2_mb = _run_baseline_r1_r2(mft_records)
    findings, summary, prop_keys, prop_ms, prop_mb = _run_proposed_engine(
        mft_records, usn_map, usn_meta, logfile, args.min_score
    )

    ablation_rows = [
        _score_metrics(truth, b1_keys, "Baseline 1 (R1 only)", b1_ms, b1_mb),
        _score_metrics(truth, b2_keys, "Baseline 2 (R1+R2, no B1)", b2_ms, b2_mb),
        _score_metrics(truth, prop_keys, f"Proposed Engine (R1-R7+B1, >={args.min_score})", prop_ms, prop_mb),
    ]

    sweep_rows: list[dict[str, Any]] = []
    if args.threshold_sweep:
        for cutoff in (20, 30, 40, 50, 60, 70):
            keys: set[str] = set()
            for f in findings:
                if f.score >= cutoff:
                    if f.file_name:
                        keys.add(f.file_name.lower())
                    if f.file_path:
                        keys.add(f.file_path.lower().replace("/", "\\"))
            sweep_rows.append(_score_metrics(truth, keys, f"Threshold >= {cutoff}", prop_ms, prop_mb))

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "ablation_metrics.json"
    csv_path = out_dir / "ablation_report.csv"

    report_payload = {
        "inputs": {
            "mft": str(args.mft),
            "usn": str(args.usn) if args.usn else None,
            "logfile": str(args.logfile) if args.logfile else None,
            "groundTruth": str(args.ground_truth),
            "groundTruthRows": len(truth),
            "mftRecords": len(mft_records),
        },
        "engineSummary": summary,
        "minScore": args.min_score,
        "ablation": ablation_rows,
        "thresholdSweep": sweep_rows,
    }
    json_path.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")

    fieldnames = ["model", "tp", "fp", "tn", "fn", "precision", "recall", "f1", "fpr", "runtimeMs", "peakRamMb"]
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(ablation_rows)

    _print_markdown_table(ablation_rows)
    if sweep_rows:
        print("\nThreshold sweep (Proposed Engine):")
        _print_markdown_table(sweep_rows)

    print(f"\nSaved: {json_path}")
    print(f"Saved: {csv_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

