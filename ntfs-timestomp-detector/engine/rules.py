"""R1-R7 detection rules, B1 benign filters, and risk scoring."""
from __future__ import annotations

import statistics
from collections import defaultdict

from models import Finding, LogFileData, MftRecord, RuleHit, UsnEvent, ns_to_iso

TOLERANCE_NS = 1_000_000  # 1 ms tolerance for normal NTFS tick ordering
DAY_NS = 86_400 * 1_000_000_000

_BENIGN_OS_PATHS = (
    "\\windows\\winsxs\\",
    "\\windows\\servicing\\",
    "\\windows\\installer\\",
    "\\programdata\\package cache\\",
)

_ARCHIVE_PATH_HINTS = ("unzip", "extract", "archive", "7z", "zip")
_DATA_EDIT_REASONS = {"DATA_OVERWRITE", "DATA_EXTEND", "DATA_TRUNCATION"}


def severity_for_score(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 40:
        return "Medium"
    if score >= 20:
        return "Low"
    return "Clean"


def _has_zero_subsec(ns: int | None) -> bool:
    return ns is not None and (ns % 1_000_000_000) == 0


def _has_ms_truncation(ns: int | None) -> bool:
    return ns is not None and (ns % 1_000_000) == 0


def _is_even_dos_second(ns: int | None) -> bool:
    return ns is not None and (ns % 1_000_000_000) == 0 and ((ns // 1_000_000_000) % 2) == 0


def _build_parent_clusters(records: list[MftRecord]) -> tuple[dict[int, int], dict[int, int]]:
    """Count sibling files per parent directory with even 2-sec DOS timestamps or R2-like copies."""
    even_dos_by_parent: dict[int, int] = defaultdict(int)
    copy_like_by_parent: dict[int, int] = defaultdict(int)
    for rec in records:
        if rec.parent_entry is None or not rec.si or not rec.fn:
            continue
        if _is_even_dos_second(rec.si.modified_ns) or _is_even_dos_second(rec.si.created_ns):
            even_dos_by_parent[rec.parent_entry] += 1
        if rec.si.modified_ns and rec.fn.created_ns and rec.si.modified_ns + TOLERANCE_NS < rec.fn.created_ns:
            copy_like_by_parent[rec.parent_entry] += 1
    return even_dos_by_parent, copy_like_by_parent


def _build_entry_bucket_medians(records: list[MftRecord], bucket_size: int = 500) -> dict[int, float]:
    buckets: dict[int, list[int]] = defaultdict(list)
    for rec in records:
        if rec.in_use and rec.fn and rec.fn.created_ns is not None and rec.seq_number <= 2:
            buckets[rec.entry_number // bucket_size].append(rec.fn.created_ns)
    return {b: statistics.median(vals) for b, vals in buckets.items() if len(vals) >= 10}


def evaluate_all(
    mft_records: list[MftRecord],
    usn_by_entry: dict[int, list[UsnEvent]],
    usn_meta: dict | None,
    logfile: LogFileData | None,
) -> tuple[list[Finding], dict[str, int]]:
    findings: list[Finding] = []
    summary = {"totalRecords": len(mft_records), "critical": 0, "high": 0, "medium": 0, "low": 0, "clean": 0}

    even_dos_counts, copy_counts = _build_parent_clusters(mft_records)
    bucket_medians = _build_entry_bucket_medians(mft_records)

    has_usn = bool(usn_by_entry)
    has_logfile_events = bool(logfile and logfile.source_mode == "csv_events" and logfile.events_by_entry)

    for rec in mft_records:
        hits: list[RuleHit] = []
        notes: list[str] = []
        si = rec.si
        fn = rec.fn
        entry_usn = usn_by_entry.get(rec.entry_number, [])
        entry_logs = logfile.events_by_entry.get(rec.entry_number, []) if has_logfile_events and logfile else []

        r1_hit = False
        r3_hit = False
        r4_hit = False
        r5_hit = False
        r6_hit = False
        archive_like = False

        if si and fn:
            # R1: $SI Created earlier than $FN Created
            if si.created_ns is not None and fn.created_ns is not None:
                if si.created_ns + TOLERANCE_NS < fn.created_ns:
                    r1_hit = True
                    hits.append(RuleHit("R1", 30, "$SI Created precedes $FN Created"))

            # R3: Zeroed sub-seconds or ms truncation (while $FN keeps finer ticks)
            fn_has_subsec = bool(
                (fn.created_ns and (fn.created_ns % 1_000_000) != 0)
                or (fn.modified_ns and (fn.modified_ns % 1_000_000) != 0)
            )
            zero_c = _has_zero_subsec(si.created_ns)
            zero_m = _has_zero_subsec(si.modified_ns)
            trunc_c = _has_ms_truncation(si.created_ns) and fn_has_subsec
            if zero_c or zero_m or trunc_c:
                r3_hit = True
                path_lower = rec.full_path.lower()
                sibling_dos = even_dos_counts.get(rec.parent_entry or -1, 0)
                if (
                    (_is_even_dos_second(si.modified_ns) or _is_even_dos_second(si.created_ns))
                    and (sibling_dos >= 3 or any(k in path_lower for k in _ARCHIVE_PATH_HINTS))
                ):
                    archive_like = True
                    hits.append(RuleHit("R3", 5, "2-second zeroed timestamp matches archive/ZIP extraction pattern"))
                else:
                    label = "Zeroed sub-second precision on $SI" if (zero_c or zero_m) else "Millisecond-truncated $SI vs finer $FN"
                    hits.append(RuleHit("R3", 15, label))

        # R4: BASIC_INFO_CHANGE without accompanying data edit in USN
        if has_usn and entry_usn:
            has_basic = any("BASIC_INFO_CHANGE" in ev.reasons for ev in entry_usn)
            has_data_edit = any(_DATA_EDIT_REASONS.intersection(ev.reasons) for ev in entry_usn)
            if has_basic and not has_data_edit:
                r4_hit = True
                hits.append(RuleHit("R4", 20, "USN BASIC_INFO_CHANGE recorded without content modification"))

            # R5: $SI Created/Modified predates earliest FILE_CREATE event for this entry
            create_times = [ev.timestamp_ns for ev in entry_usn if "FILE_CREATE" in ev.reasons]
            if create_times and si:
                earliest_create = min(create_times)
                if (
                    (si.created_ns is not None and si.created_ns + 1_000_000_000 < earliest_create)
                    or (si.modified_ns is not None and si.modified_ns + 1_000_000_000 < earliest_create)
                ):
                    r5_hit = True
                    hits.append(RuleHit("R5", 30, "$SI timestamp predates USN FILE_CREATE event for this entry"))
            elif not create_times:
                notes.append("usn_no_file_create_for_entry")
        elif has_usn:
            notes.append("usn_rolled_over_or_missing_entry")

        # R2: $SI Modified earlier than $FN Created (weak standalone signal)
        if si and fn and si.modified_ns is not None and fn.created_ns is not None:
            if si.modified_ns + TOLERANCE_NS < fn.created_ns:
                weight = 10 if (r1_hit or r4_hit) else 5
                hits.append(RuleHit("R2", weight, "$SI Modified precedes $FN Created (common on normal file copies)"))

        # R6: $LogFile redo/undo conflict (CSV event mode)
        if entry_logs and fn and fn.created_ns is not None:
            for ev in entry_logs:
                new_si_c = ev.get("si_created_new_ns")
                old_si_c = ev.get("si_created_old_ns")
                if new_si_c is not None and new_si_c + TOLERANCE_NS < fn.created_ns:
                    r6_hit = True
                    hits.append(RuleHit("R6", 30, f"$LogFile LSN {ev.get('lsn')} shows $SI Created rewrite earlier than $FN Created"))
                    break
                if (
                    old_si_c is not None
                    and si
                    and si.created_ns is not None
                    and abs(old_si_c - si.created_ns) > 1_000_000_000
                    and si.created_ns + TOLERANCE_NS < fn.created_ns
                ):
                    r6_hit = True
                    hits.append(RuleHit("R6", 30, f"$LogFile LSN {ev.get('lsn')} conflicts with current backdated $SI Created"))
                    break

        # R7: MFT entry-number / neighbourhood creation-date anomaly
        median_fn = bucket_medians.get(rec.entry_number // 500)
        if (
            median_fn is not None
            and si
            and si.created_ns is not None
            and fn
            and fn.created_ns is not None
            and rec.seq_number <= 2
            and abs(fn.created_ns - median_fn) < 7 * DAY_NS
            and si.created_ns < median_fn - 30 * DAY_NS
        ):
            hits.append(RuleHit("R7", 15, "$SI Created is >30 days older than neighbouring MFT entry cluster"))

        # B1: Benign context suppression (never overrides strong multi-artifact R1+R5/R6)
        strong_contradiction = r1_hit and (r5_hit or r6_hit)
        if hits and not strong_contradiction:
            path_lower = rec.full_path.lower()
            if archive_like and not r1_hit and not r4_hit:
                hits.append(RuleHit("B1", -10, "Benign modifier: batch archive extraction pattern"))
            elif any(p in path_lower for p in _BENIGN_OS_PATHS) and not r5_hit and not r6_hit:
                hits.append(RuleHit("B1", -15, "Benign modifier: Windows servicing/installer path"))
            elif (
                len(hits) == 1
                and hits[0].id == "R2"
                and copy_counts.get(rec.parent_entry or -1, 0) >= 3
            ):
                hits.append(RuleHit("B1", -5, "Benign modifier: sibling Explorer copy batch"))

        score = max(0, min(100, sum(h.weight for h in hits)))
        sev = severity_for_score(score)
        summary[sev.lower()] += 1

        if score >= 20 or len(hits) > 0 and sev != "Clean":
            findings.append(
                Finding(
                    entry_ref=f"{rec.entry_number}-{rec.seq_number}",
                    file_name=rec.file_name,
                    file_path=rec.full_path,
                    score=score,
                    severity=sev,
                    si_created=ns_to_iso(si.created_ns) if si else None,
                    fn_created=ns_to_iso(fn.created_ns) if fn else None,
                    si_modified=ns_to_iso(si.modified_ns) if si else None,
                    fn_modified=ns_to_iso(fn.modified_ns) if fn else None,
                    si_mft_changed=ns_to_iso(si.mft_changed_ns) if si else None,
                    fn_mft_changed=ns_to_iso(fn.mft_changed_ns) if fn else None,
                    usn_events=[ev.to_compact_dict() for ev in entry_usn[:15]],
                    rules_triggered=[h.to_dict() for h in hits],
                    coverage_notes=notes,
                )
            )

    findings.sort(key=lambda f: (-f.score, f.entry_ref))
    return findings, summary


def evaluate_usn_only(usn_by_entry: dict[int, list[UsnEvent]]) -> tuple[list[Finding], dict[str, int]]:
    """Fallback heuristic mode when only $UsnJrnl:$J is uploaded without $MFT."""
    findings: list[Finding] = []
    summary = {"totalRecords": len(usn_by_entry), "critical": 0, "high": 0, "medium": 0, "low": 0, "clean": 0}

    for entry_num, events in usn_by_entry.items():
        if not events:
            continue
        ordered = sorted(events, key=lambda e: e.usn)
        hits: list[RuleHit] = []
        has_basic = any("BASIC_INFO_CHANGE" in e.reasons for e in ordered)
        has_data_edit = any(_DATA_EDIT_REASONS.intersection(e.reasons) for e in ordered)

        if has_basic and not has_data_edit:
            hits.append(RuleHit("R4", 20, "USN BASIC_INFO_CHANGE recorded without content modification"))

        # Check non-monotonic timestamps across increasing USN numbers
        backsteps = 0
        for prev, cur in zip(ordered, ordered[1:]):
            if cur.timestamp_ns + 1_000_000_000 < prev.timestamp_ns:
                backsteps += 1
        if backsteps:
            hits.append(RuleHit("R5", 30, f"Detected {backsteps} timestamp rollback(s) across ascending USN sequence"))

        score = max(0, min(100, sum(h.weight for h in hits)))
        sev = severity_for_score(score)
        summary[sev.lower()] += 1
        if score >= 20:
            latest = ordered[-1]
            findings.append(
                Finding(
                    entry_ref=f"{entry_num}-{latest.seq_number}",
                    file_name=latest.file_name,
                    file_path=latest.file_name,
                    score=score,
                    severity=sev,
                    si_created=None,
                    fn_created=None,
                    si_modified=None,
                    fn_modified=None,
                    si_mft_changed=None,
                    fn_mft_changed=None,
                    usn_events=[e.to_compact_dict() for e in ordered[:15]],
                    rules_triggered=[h.to_dict() for h in hits],
                    coverage_notes=["partial_usn_only_no_mft"],
                )
            )

    findings.sort(key=lambda f: (-f.score, f.entry_ref))
    return findings, summary