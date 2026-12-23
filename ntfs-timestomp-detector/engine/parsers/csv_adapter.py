"""MFTECmd, LogFileParser, and custom CSV normalizer."""
from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path
from typing import Any

from models import LogFileData, MftRecord, TimestampSet, UsnEvent, iso_to_ns
from parsers.usn_parser import decode_usn_reasons

MAX_FILENAME_LEN = 512
MAX_PATH_LEN = 4096


def _clip(val: str, limit: int) -> str:
    return val if len(val) <= limit else val[:limit]


def _pick(row: dict[str, str], *keys: str) -> str:
    for k in keys:
        val = row.get(k)
        if isinstance(val, str) and val.strip() != "":
            return val.strip()
    return ""


def _parse_int(val: str, default: int | None = None) -> int | None:
    if not val:
        return default
    try:
        return int(val, 0)
    except ValueError:
        return default


def _parse_bool(val: str, default: bool = True) -> bool:
    if not val:
        return default
    return val.strip().lower() in {"true", "1", "yes", "y"}


def _iter_normalized_rows(path: Path):
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        sample = fh.read(2048)
        fh.seek(0)
        delim = "\t" if sample.count("\t") > sample.count(",") else ","
        reader = csv.DictReader(fh, delimiter=delim, restkey="_extra", restval="")
        while True:
            try:
                row = next(reader)
            except StopIteration:
                break
            except csv.Error:
                continue
            if not isinstance(row, dict):
                continue
            normalized: dict[str, str] = {}
            for k, v in row.items():
                if not isinstance(k, str) or k == "_extra":
                    continue
                norm_k = k.strip().lower().replace(" ", "_")
                norm_v = v.strip() if isinstance(v, str) else ""
                normalized[norm_k] = norm_v
            if normalized:
                yield normalized


def parse_mft_csv(path: Path) -> tuple[list[MftRecord], dict]:
    records: list[MftRecord] = []
    for row in _iter_normalized_rows(path):
        entry = _parse_int(_pick(row, "entrynumber", "mft_entry", "entry"))
        if entry is None or entry < 0:
            continue
        seq = _parse_int(_pick(row, "sequencenumber", "seq_number", "seq"), 0) or 0
        parent_entry = _parse_int(_pick(row, "parententrynumber", "parent_entry", "parent"))
        parent_seq = _parse_int(_pick(row, "parentsequencenumber", "parent_seq"))
        lsn = _parse_int(_pick(row, "logfilesequencenumber", "lsn"), 0) or 0
        fname = _clip(_pick(row, "filename", "file_name", "name"), MAX_FILENAME_LEN)
        ppath = _clip(_pick(row, "parentpath", "parent_path"), MAX_PATH_LEN)
        raw_full = f"{ppath}\\{fname}".replace("\\\\", "\\") if ppath and fname else _pick(row, "fullpath", "full_path", "path") or f"\\{fname}"
        full_path = _clip(raw_full, MAX_PATH_LEN)

        si = TimestampSet(
            created_ns=iso_to_ns(_pick(row, "created0x10", "si_created", "sicreated")),
            modified_ns=iso_to_ns(_pick(row, "lastmodified0x10", "si_modified", "simodified")),
            mft_changed_ns=iso_to_ns(_pick(row, "lastrecordchange0x10", "si_mft_changed", "si_changed")),
            accessed_ns=iso_to_ns(_pick(row, "lastaccess0x10", "lastaccessed0x10", "si_accessed")),
        )
        fn = TimestampSet(
            created_ns=iso_to_ns(_pick(row, "created0x30", "fn_created", "fncreated")),
            modified_ns=iso_to_ns(_pick(row, "lastmodified0x30", "fn_modified", "fnmodified")),
            mft_changed_ns=iso_to_ns(_pick(row, "lastrecordchange0x30", "fn_mft_changed", "fn_changed")),
            accessed_ns=iso_to_ns(_pick(row, "lastaccess0x30", "lastaccessed0x30", "fn_accessed")),
        )
        records.append(
            MftRecord(
                entry_number=entry,
                seq_number=seq,
                parent_entry=parent_entry,
                parent_seq=parent_seq,
                lsn=lsn,
                in_use=_parse_bool(_pick(row, "inuse", "in_use"), True),
                is_dir=_parse_bool(_pick(row, "isdirectory", "is_dir"), False),
                file_name=fname,
                full_path=full_path,
                si=si if any(v is not None for v in vars(si).values()) else None,
                fn=fn if any(v is not None for v in vars(fn).values()) else None,
                file_size=_parse_int(_pick(row, "filesize", "file_size", "size")),
            )
        )
    return records, {"parsed_records": len(records), "source": "csv"}


def parse_usn_csv(path: Path) -> tuple[dict[int, list[UsnEvent]], dict]:
    events_by_entry: dict[int, list[UsnEvent]] = defaultdict(list)
    total = 0
    earliest: int | None = None
    latest: int | None = None

    for row in _iter_normalized_rows(path):
        entry = _parse_int(_pick(row, "entrynumber", "mft_entry", "entry"))
        ts_ns = iso_to_ns(_pick(row, "updatetimestamp", "timestamp"))
        if entry is None or ts_ns is None:
            continue
        seq = _parse_int(_pick(row, "sequencenumber", "seq_number", "seq"), 0) or 0
        parent_entry = _parse_int(_pick(row, "parententrynumber", "parent_entry"))
        usn = _parse_int(_pick(row, "updatesequencenumber", "usn"), total) or total
        fname = _clip(_pick(row, "name", "filename", "file_name"), MAX_FILENAME_LEN)
        raw_reason = _pick(row, "updatereasons", "update_reasons", "reason")

        reason_mask = _parse_int(raw_reason)
        if reason_mask is not None:
            reasons = decode_usn_reasons(reason_mask)
        else:
            reasons = [r.strip().upper() for r in raw_reason.replace(",", "|").split("|") if r.strip()]
            reason_mask = 0

        events_by_entry[entry].append(UsnEvent(entry, seq, parent_entry, usn, ts_ns, reason_mask, reasons, fname))
        total += 1
        earliest = ts_ns if earliest is None else min(earliest, ts_ns)
        latest = ts_ns if latest is None else max(latest, ts_ns)

    return events_by_entry, {
        "total_events": total,
        "earliest_ns": earliest,
        "latest_ns": latest,
        "source": "csv",
    }


def parse_logfile_csv(path: Path) -> LogFileData:
    data = LogFileData(source_mode="csv_events")
    for row in _iter_normalized_rows(path):
        entry = _parse_int(_pick(row, "entrynumber", "mft_entry", "entry"))
        if entry is None:
            continue
        lsn = _parse_int(_pick(row, "lsn"), 0) or 0
        if lsn > 0:
            data.min_lsn = lsn if data.min_lsn is None else min(data.min_lsn, lsn)
            data.max_lsn = lsn if data.max_lsn is None else max(data.max_lsn, lsn)
        ev: dict[str, Any] = {
            "lsn": lsn,
            "operation": _pick(row, "redooperation", "operation", "logfile_op", "undooperation"),
            "timestamp_ns": iso_to_ns(_pick(row, "timestamp", "event_time")),
            "si_created_new_ns": iso_to_ns(_pick(row, "si_created_new", "new_si_created")),
            "si_created_old_ns": iso_to_ns(_pick(row, "si_created_old", "old_si_created")),
            "file_name": _clip(_pick(row, "filename", "file_name", "name"), MAX_FILENAME_LEN),
        }
        data.events_by_entry.setdefault(entry, []).append(ev)
    return data