"""Performance & accuracy benchmark for engine/run_scan.py.

Generates synthetic $MFT + $UsnJrnl CSV datasets with 2% seeded timestomp anomalies,
runs engine/run_scan.py, and reports runtime, peak memory, Precision, Recall, F1, and FPR.

Usage:
  python tests/benchmark_engine.py --sizes 10000 50000
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ENGINE_DIR = REPO_ROOT / "engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from parsers.csv_adapter import parse_mft_csv, parse_usn_csv
from rules import evaluate_all


def _generate_dataset(out_dir: Path, total_rows: int, anomaly_rate: float = 0.02) -> tuple[Path, Path, set[str]]:
    mft_path = out_dir / f"bench_mft_{total_rows}.csv"
    usn_path = out_dir / f"bench_usn_{total_rows}.csv"
    seeded_entries: set[str] = set()
    step = max(1, int(round(1.0 / anomaly_rate)))

    with mft_path.open("w", encoding="utf-8", newline="") as mf, usn_path.open("w", encoding="utf-8", newline="") as uf:
        mw = csv.writer(mf)
        uw = csv.writer(uf)
        mw.writerow([
            "EntryNumber", "SequenceNumber", "ParentEntryNumber", "InUse", "IsDirectory",
            "FileName", "ParentPath", "Created0x10", "LastModified0x10", "LastRecordChange0x10",
            "Created0x30", "LastModified0x30", "LastRecordChange0x30",
        ])
        uw.writerow([
            "EntryNumber", "SequenceNumber", "ParentEntryNumber", "UpdateSequenceNumber",
            "UpdateTimestamp", "UpdateReasons", "Name",
        ])

        usn_seq = 10_000
        for i in range(1, total_rows + 1):
            entry = 1000 + i
            parent = 100 + (i // 50)
            sec = i % 60
            minute = (i // 60) % 60
            hour = (i // 3600) % 24
            fn_ts = f"2026-05-10T{hour:02d}:{minute:02d}:{sec:02d}.{(i * 137) % 9999999:07d}Z"

            if i % step == 0:
                # Seeded timestomp: backdated zeroed $SI + FILE_CREATE + BASIC_INFO_CHANGE
                si_ts = "2019-01-01T00:00:00.0000000Z"
                fname = f"stomp_{i}.exe"
                seeded_entries.add(f"{entry}-1")
                mw.writerow([entry, 1, parent, "True", "False", fname, "\\Users\\Lab\\Downloads", si_ts, si_ts, si_ts, fn_ts, fn_ts, fn_ts])
                uw.writerow([entry, 1, parent, usn_seq, fn_ts, "FILE_CREATE", fname])
                usn_seq += 64
                uw.writerow([entry, 1, parent, usn_seq, "2026-05-11T00:00:00.1234567Z", "BASIC_INFO_CHANGE", fname])
                usn_seq += 64
            else:
                fname = f"doc_{i}.txt"
                mw.writerow([entry, 1, parent, "True", "False", fname, "\\Users\\Lab\\Docs", fn_ts, fn_ts, fn_ts, fn_ts, fn_ts, fn_ts])
                if i % 5 == 0:
                    uw.writerow([entry, 1, parent, usn_seq, fn_ts, "FILE_CREATE|CLOSE", fname])
                    usn_seq += 64

    return mft_path, usn_path, seeded_entries


def _run_one(size: int, min_score: int) -> dict[str, float | int]:
    with tempfile.TemporaryDirectory(prefix="ntfs_bench_") as tmp:
        tmp_dir = Path(tmp)
        mft_path, usn_path, seeded = _generate_dataset(tmp_dir, size)

        tracemalloc.start()
        t0 = time.perf_counter()
        mft_records, _ = parse_mft_csv(mft_path)
        usn_map, usn_meta = parse_usn_csv(usn_path)
        findings, summary = evaluate_all(mft_records, usn_map, usn_meta, None)
        elapsed_s = time.perf_counter() - t0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        predicted = {f.entry_ref for f in findings if f.score >= min_score}
        tp = len(predicted & seeded)
        fp = len(predicted - seeded)
        fn = len(seeded - predicted)
        tn = max(0, size - tp - fp - fn)

        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0

        return {
            "rows": size,
            "runtime_s": elapsed_s,
            "peak_mb": peak_bytes / (1024 * 1024),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "fpr": fpr,
            "total_records": summary["totalRecords"],
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark NTFS timestomp engine speed, RAM, and accuracy")
    parser.add_argument("--sizes", nargs="+", type=int, default=[10000, 50000], help="Row counts to benchmark")
    parser.add_argument("--min-score", type=int, default=40, help="Positive prediction score threshold (default: 40)")
    args = parser.parse_args()

    header = f"{'Rows':>10} | {'Time (s)':>8} | {'Peak MB':>8} | {'Prec':>6} | {'Recall':>6} | {'F1':>6} | {'FPR':>6}"
    print(header)
    print("-" * len(header))
    for size in args.sizes:
        m = _run_one(size, args.min_score)
        print(
            f"{m['rows']:>10,} | {m['runtime_s']:>8.2f} | {m['peak_mb']:>8.1f} | "
            f"{m['precision']:>6.3f} | {m['recall']:>6.3f} | {m['f1']:>6.3f} | {m['fpr']:>6.4f}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

