"""Evaluate engine results.json against a labeled ground_truth.csv file."""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark NTFS Timestomp detection precision/recall/F1")
    parser.add_argument("--results", required=True, help="Path to results.json emitted by engine/run_scan.py")
    parser.add_argument("--ground-truth", required=True, help="CSV with FileName,Label (timestomped|clean)")
    parser.add_argument("--min-score", type=int, default=40, help="Score threshold to count as positive (default: 40 / Medium)")
    args = parser.parse_args()

    payload = json.loads(Path(args.results).read_text(encoding="utf-8"))
    by_name: dict[str, dict] = {}
    for f in payload.get("findings", []):
        key = f.get("fileName", "").lower()
        if key not in by_name or f.get("score", 0) > by_name[key].get("score", 0):
            by_name[key] = f

    tp = fp = tn = fn = 0
    details: list[str] = []

    with Path(args.ground_truth).open("r", encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            name = (row.get("FileName") or "").strip()
            label = (row.get("Label") or "").strip().lower()
            if not name or label not in {"timestomped", "clean"}:
                continue
            finding = by_name.get(name.lower())
            score = int(finding["score"]) if finding else 0
            predicted_pos = score >= args.min_score
            actual_pos = label == "timestomped"

            if actual_pos and predicted_pos:
                tp += 1
                verdict = "TP"
            elif not actual_pos and predicted_pos:
                fp += 1
                verdict = "FP"
            elif not actual_pos and not predicted_pos:
                tn += 1
                verdict = "TN"
            else:
                fn += 1
                verdict = "FN"

            details.append(f"  [{verdict}] {name:<24} label={label:<11} score={score:>3} ({finding['severity'] if finding else 'Clean'})")

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    print(f"Coverage: {payload.get('coverage')} | Threshold: >= {args.min_score}")
    print(f"TP={tp}  FP={fp}  TN={tn}  FN={fn}")
    print(f"Precision={precision:.3f}  Recall={recall:.3f}  F1={f1:.3f}")
    print("Per-file breakdown:")
    for line in details:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

