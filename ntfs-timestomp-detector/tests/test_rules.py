"""Unit tests for R1-R7 detection rules, B1 benign filters, and USN-only fallback."""
from __future__ import annotations

import sys
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parent.parent / "engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from models import LogFileData, MftRecord, TimestampSet, UsnEvent, iso_to_ns
from rules import evaluate_all, evaluate_usn_only, severity_for_score


def _rec(
    entry: int,
    name: str,
    path: str,
    si_c: str,
    fn_c: str,
    si_m: str | None = None,
    fn_m: str | None = None,
    parent: int = 10,
    seq: int = 1,
) -> MftRecord:
    si_m_ns = iso_to_ns(si_m or si_c)
    fn_m_ns = iso_to_ns(fn_m or fn_c)
    return MftRecord(
        entry_number=entry,
        seq_number=seq,
        parent_entry=parent,
        file_name=name,
        full_path=path,
        si=TimestampSet(iso_to_ns(si_c), si_m_ns, si_m_ns, si_m_ns),
        fn=TimestampSet(iso_to_ns(fn_c), fn_m_ns, fn_m_ns, fn_m_ns),
    )


def test_r1_r2_r3_and_archive_dos_modifier():
    # Genuine zeroed sub-second backdate (R1 + R3(+15) + R2(+10) = 55 Medium)
    stomped = _rec(
        100,
        "payload.exe",
        "\\Users\\Alice\\payload.exe",
        "2020-01-01T00:00:00.0000000Z",
        "2026-05-10T14:22:09.4812031Z",
    )
    # Archive extraction cluster: 3 siblings with even 2-sec DOS timestamps, SI Created == FN Created
    archive_recs = [
        _rec(
            200 + i,
            f"asset_{i}.dat",
            f"\\Users\\Alice\\unzip_pack\\asset_{i}.dat",
            "2026-05-10T14:22:09.4812031Z",
            "2026-05-10T14:22:09.4812031Z",
            si_m="2024-06-15T10:20:30.0000000Z",
            parent=50,
        )
        for i in range(3)
    ]

    findings, summary = evaluate_all([stomped, *archive_recs], {}, None, None)
    assert summary["medium"] == 1
    assert summary["clean"] == 3
    assert findings[0].entry_ref == "100-1"
    ids = {r["id"] for r in findings[0].rules_triggered}
    assert {"R1", "R2", "R3"}.issubset(ids)


def test_r4_r5_r6_and_strong_contradiction_bypass_b1():
    fn_c = "2026-05-10T14:22:09.4812031Z"
    si_c = "2019-01-01T00:00:00.0000000Z"

    # Placed inside WinSxS (normally eligible for B1 -15) BUT hits R1 + R5 and R1 + R6
    r5_rec = _rec(300, "win_r5.dll", "\\Windows\\WinSxS\\amd64\\win_r5.dll", si_c, fn_c)
    r6_rec = _rec(301, "win_r6.dll", "\\Windows\\WinSxS\\amd64\\win_r6.dll", si_c, fn_c)

    usn_map = {
        300: [
            UsnEvent(300, 1, 10, 100, iso_to_ns("2026-05-10T14:22:09.4810000Z"), 0x100, ["FILE_CREATE"], "win_r5.dll"),
            UsnEvent(300, 1, 10, 200, iso_to_ns("2026-05-10T14:25:00.0000000Z"), 0x8000, ["BASIC_INFO_CHANGE"], "win_r5.dll"),
        ]
    }
    logfile = LogFileData(
        source_mode="csv_events",
        min_lsn=5000,
        max_lsn=5000,
        events_by_entry={301: [{"lsn": 5000, "si_created_new_ns": iso_to_ns(si_c), "si_created_old_ns": iso_to_ns(fn_c)}]},
    )

    findings, _ = evaluate_all([r5_rec, r6_rec], usn_map, None, logfile)
    by_ref = {f.entry_ref: f for f in findings}
    r5_ids = {r["id"] for r in by_ref["300-1"].rules_triggered}
    r6_ids = {r["id"] for r in by_ref["301-1"].rules_triggered}

    assert {"R1", "R4", "R5"}.issubset(r5_ids)
    assert "B1" not in r5_ids  # R1+R5 must bypass B1
    assert {"R1", "R6"}.issubset(r6_ids)
    assert "B1" not in r6_ids  # R1+R6 must bypass B1


def test_r7_entry_bucket_median_anomaly():
    # 12 clean neighbours created in May 2026 in bucket 0 (entries 1..12)
    records = [
        _rec(
            i,
            f"n_{i}.txt",
            f"\\Data\\n_{i}.txt",
            "2026-05-10T10:00:00.1234567Z",
            "2026-05-10T10:00:00.1234567Z",
        )
        for i in range(1, 13)
    ]
    # Outlier with $SI Created > 30 days older than cluster median
    outlier = _rec(
        13,
        "backdated.bin",
        "\\Data\\backdated.bin",
        "2026-01-01T10:00:00.1234567Z",
        "2026-05-10T10:00:00.1234567Z",
    )
    records.append(outlier)

    findings, _ = evaluate_all(records, {}, None, None)
    assert len(findings) == 1
    ids = {r["id"] for r in findings[0].rules_triggered}
    assert "R7" in ids


def test_b1_suppresses_benign_winsxs_copy():
    # Only weak R2 hit inside WinSxS -> B1 (-15) clamps score to 0 (Clean)
    benign = _rec(
        900,
        "system.cfg",
        "\\Windows\\WinSxS\\pkg\\system.cfg",
        "2026-05-10T14:00:00.1234567Z",
        "2026-05-10T14:00:00.1234567Z",
        si_m="2025-01-01T00:00:00.1234567Z",
    )
    findings, summary = evaluate_all([benign], {}, None, None)
    assert findings == []
    assert summary["clean"] == 1


def test_evaluate_usn_only_detects_rollback():
    usn_map = {
        88: [
            UsnEvent(88, 1, 5, 100, iso_to_ns("2026-05-10T12:00:00.0000000Z"), 0x100, ["FILE_CREATE"], "x.exe"),
            UsnEvent(88, 1, 5, 200, iso_to_ns("2026-05-10T10:00:00.0000000Z"), 0x8000, ["BASIC_INFO_CHANGE"], "x.exe"),
        ]
    }
    findings, summary = evaluate_usn_only(usn_map)
    assert summary["medium"] == 1
    assert findings[0].score == 50
    assert findings[0].severity == severity_for_score(50)
    assert "partial_usn_only_no_mft" in findings[0].coverage_notes

