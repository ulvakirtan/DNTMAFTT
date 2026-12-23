"""Dataclasses and exact timestamp, hashing, and ISO conversion helpers."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

# 100-ns ticks between 1601-01-01 UTC (Windows FILETIME) and 1970-01-01 UTC
FILETIME_EPOCH_DIFF_100NS = 116_444_736_000_000_000
# 9999-12-31T23:59:59.9999999Z in Windows FILETIME 100-ns ticks (datetime.max boundary)
MAX_FILETIME_100NS = 2_650_467_743_999_999_999

_ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d+))?(?:Z|([+-])(\d{2}):?(\d{2}))?$"
)


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def filetime_to_ns(ft: int | None) -> int | None:
    if ft is None or isinstance(ft, bool):
        return None
    if not isinstance(ft, int) or ft <= 0 or ft > MAX_FILETIME_100NS:
        return None
    return (ft - FILETIME_EPOCH_DIFF_100NS) * 100


def ns_to_iso(ns: int | None) -> str | None:
    if ns is None or isinstance(ns, bool) or not isinstance(ns, int):
        return None
    ft = (ns // 100) + FILETIME_EPOCH_DIFF_100NS
    if ft < 0 or ft > MAX_FILETIME_100NS:
        return f"epoch_ns:{ns}"
    seconds, rem_ticks = divmod(ft, 10_000_000)
    try:
        dt = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
        return f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{rem_ticks:07d}Z"
    except (OverflowError, ValueError):
        return f"epoch_ns:{ns}"


def iso_to_ns(raw: str | None) -> int | None:
    """Parse ISO/CSV timestamps into UTC integer nanoseconds without float loss."""
    if not raw:
        return None
    text = raw.strip()
    if not text or text.lower() in {"none", "null", "n/a", "nan"}:
        return None
    m = _ISO_RE.match(text)
    if not m:
        return None
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    frac = (m.group(7) or "").ljust(9, "0")[:9]
    tz_sign, tz_h, tz_m = m.group(8), m.group(9), m.group(10)
    try:
        dt = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
        if tz_sign and tz_h and tz_m:
            offset = timedelta(hours=int(tz_h), minutes=int(tz_m))
            dt = dt - offset if tz_sign == "+" else dt + offset
        delta = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
        whole_seconds = delta.days * 86_400 + delta.seconds
        return whole_seconds * 1_000_000_000 + int(frac)
    except ValueError:
        return None


@dataclass
class TimestampSet:
    created_ns: int | None = None
    modified_ns: int | None = None
    mft_changed_ns: int | None = None
    accessed_ns: int | None = None

    def to_iso_dict(self) -> dict[str, str | None]:
        return {
            "created": ns_to_iso(self.created_ns),
            "modified": ns_to_iso(self.modified_ns),
            "mft_changed": ns_to_iso(self.mft_changed_ns),
            "accessed": ns_to_iso(self.accessed_ns),
        }


@dataclass
class MftRecord:
    entry_number: int
    seq_number: int = 0
    parent_entry: int | None = None
    parent_seq: int | None = None
    lsn: int = 0
    in_use: bool = True
    is_dir: bool = False
    file_name: str = ""
    full_path: str = ""
    si: TimestampSet | None = None
    fn: TimestampSet | None = None
    fn_namespace: int | None = None
    file_size: int | None = None


@dataclass
class UsnEvent:
    entry_number: int
    seq_number: int
    parent_entry: int | None
    usn: int
    timestamp_ns: int
    reason_mask: int
    reasons: list[str]
    file_name: str

    def to_compact_dict(self) -> dict[str, Any]:
        return {
            "usn": self.usn,
            "timestamp": ns_to_iso(self.timestamp_ns),
            "reasons": self.reasons,
            "file_name": self.file_name,
        }


@dataclass
class LogFileData:
    source_mode: str  # "raw_header_scan" or "csv_events"
    page_count: int = 0
    valid_rcrd_pages: int = 0
    has_rstr: bool = False
    corrupt_fixups: int = 0
    min_lsn: int | None = None
    max_lsn: int | None = None
    events_by_entry: dict[int, list[dict[str, Any]]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


@dataclass
class RuleHit:
    id: str
    weight: int
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "weight": self.weight, "detail": self.detail}


@dataclass
class Finding:
    entry_ref: str
    file_name: str
    file_path: str
    score: int
    severity: str
    si_created: str | None
    fn_created: str | None
    si_modified: str | None
    fn_modified: str | None
    si_mft_changed: str | None
    fn_mft_changed: str | None
    usn_events: list[dict[str, Any]]
    rules_triggered: list[dict[str, Any]]
    coverage_notes: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "entryRef": self.entry_ref,
            "fileName": self.file_name,
            "filePath": self.file_path,
            "score": self.score,
            "severity": self.severity,
            "timestamps": {
                "siCreated": self.si_created,
                "fnCreated": self.fn_created,
                "siModified": self.si_modified,
                "fnModified": self.fn_modified,
                "siMftChanged": self.si_mft_changed,
                "fnMftChanged": self.fn_mft_changed,
            },
            "usnEvents": self.usn_events,
            "rulesTriggered": self.rules_triggered,
            "coverageNotes": self.coverage_notes,
        }