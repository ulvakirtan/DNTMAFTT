"""Synthetic test dataset generator."""
from __future__ import annotations

import argparse
import csv
from pathlib import Path


def generate(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    mft_rows = [
        ["EntryNumber", "SequenceNumber", "ParentEntryNumber", "ParentPath", "FileName", "InUse", "IsDirectory", "LogfileSequenceNumber",
         "Created0x10", "LastModified0x10", "LastRecordChange0x10", "LastAccessed0x10",
         "Created0x30", "LastModified0x30", "LastRecordChange0x30", "LastAccessed0x30", "FileSize"],
        # Clean file
        [1001, 1, 100, r"\Users\Demo\Documents", "readme.txt", True, False, 50100,
         "2026-05-10 14:22:09.4812031", "2026-05-10 14:22:09.4812031", "2026-05-10 14:22:09.4812031", "2026-05-10 14:22:09.4812031",
         "2026-05-10 14:22:09.4812031", "2026-05-10 14:22:09.4812031", "2026-05-10 14:22:09.4812031", "2026-05-10 14:22:09.4812031", 1024],
        # Normal Explorer copy (SI Modified < FN Created)
        [1002, 1, 100, r"\Users\Demo\Documents", "notes_copy.txt", True, False, 50112,
         "2026-05-10 15:00:00.1111111", "2025-11-01 10:00:00.2222222", "2026-05-10 15:00:00.1111111", "2026-05-10 15:00:00.1111111",
         "2026-05-10 15:00:00.1111111", "2026-05-10 15:00:00.1111111", "2026-05-10 15:00:00.1111111", "2026-05-10 15:00:00.1111111", 2048],
        # Classic timestomped payload (R1 + R2 + R3 + R4 + R5 + R6 -> Critical)
        [1003, 1, 200, r"\Users\Demo\Downloads", "update.exe", True, False, 50500,
         "2019-01-01 00:00:00.0000000", "2019-01-01 00:00:00.0000000", "2019-01-01 00:00:00.0000000", "2019-01-01 00:00:00.0000000",
         "2026-05-10 14:22:09.4812031", "2026-05-10 14:22:09.4812031", "2026-05-10 14:22:09.4812031", "2026-05-10 14:22:09.4812031", 491520],
        # Partial timestomp (R1 + R3 + R4 -> High)
        [1004, 1, 200, r"\Users\Demo\Downloads", "helper.dll", True, False, 50520,
         "2022-03-14 08:15:30.0000000", "2026-05-10 14:20:00.1234567", "2026-05-10 14:20:00.1234567", "2026-05-10 14:20:00.1234567",
         "2026-05-10 14:10:00.9123456", "2026-05-10 14:10:00.9123456", "2026-05-10 14:10:00.9123456", "2026-05-10 14:10:00.9123456", 98304],
    ]
    # 5-file Windows Explorer ZIP extraction batch (2-second even DOS modified times)
    for i in range(5):
        mft_rows.append([
            1100 + i, 1, 500, r"\Users\Demo\Downloads\archive_extract", f"asset_{i + 1}.png", True, False, 51000 + i,
            f"2026-05-10 16:00:0{i}.5123456", f"2025-08-12 09:30:0{i * 2}.0000000",
            f"2026-05-10 16:00:0{i}.5123456", f"2026-05-10 16:00:0{i}.5123456",
            f"2026-05-10 16:00:0{i}.5123456", f"2026-05-10 16:00:0{i}.5123456",
            f"2026-05-10 16:00:0{i}.5123456", f"2026-05-10 16:00:0{i}.5123456", 12000 + i * 500,
        ])

    with (out_dir / "sample_mft.csv").open("w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows(mft_rows)

    usn_rows = [
        ["EntryNumber", "SequenceNumber", "ParentEntryNumber", "Name", "UpdateSequenceNumber", "UpdateTimestamp", "UpdateReasons"],
        [1001, 1, 100, "readme.txt", 10000, "2026-05-10 14:22:09.4810000", "FILE_CREATE"],
        [1001, 1, 100, "readme.txt", 10080, "2026-05-10 14:22:09.4900000", "DATA_EXTEND|CLOSE"],
        [1003, 1, 200, "update.exe", 10200, "2026-05-10 14:22:09.4810000", "FILE_CREATE"],
        [1003, 1, 200, "update.exe", 10360, "2026-05-10 14:25:01.1023300", "BASIC_INFO_CHANGE"],
        [1004, 1, 200, "helper.dll", 10440, "2026-05-10 14:25:10.5000000", "BASIC_INFO_CHANGE"],
    ]
    with (out_dir / "sample_usn.csv").open("w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows(usn_rows)

    log_rows = [
        ["EntryNumber", "LSN", "RedoOperation", "Timestamp", "SI_Created_Old", "SI_Created_New", "FileName"],
        [1003, 99123456, "UpdateResidentValue", "2026-05-10 14:25:01.1023300",
         "2026-05-10 14:22:09.4812031", "2019-01-01 00:00:00.0000000", "update.exe"],
    ]
    with (out_dir / "sample_logfile.csv").open("w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows(log_rows)

    print(f"Sample CSVs written to {out_dir}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default="sample_data")
    generate(Path(ap.parse_args().out_dir))