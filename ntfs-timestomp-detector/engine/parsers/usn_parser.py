"""Raw $UsnJrnl:$J v2/v3 parser with sparse-zero skipping."""
from __future__ import annotations

import struct
from collections import defaultdict
from pathlib import Path

from models import UsnEvent, filetime_to_ns

USN_REASON_FLAGS: list[tuple[int, str]] = [
    (0x00000001, "DATA_OVERWRITE"),
    (0x00000002, "DATA_EXTEND"),
    (0x00000004, "DATA_TRUNCATION"),
    (0x00000100, "FILE_CREATE"),
    (0x00000200, "FILE_DELETE"),
    (0x00000400, "EA_CHANGE"),
    (0x00000800, "SECURITY_CHANGE"),
    (0x00001000, "RENAME_OLD_NAME"),
    (0x00002000, "RENAME_NEW_NAME"),
    (0x00008000, "BASIC_INFO_CHANGE"),
    (0x00100000, "REPARSE_POINT_CHANGE"),
    (0x00200000, "STREAM_CHANGE"),
    (0x80000000, "CLOSE"),
]

_MAX_EVENTS_PER_ENTRY = 50


def decode_usn_reasons(mask: int) -> list[str]:
    return [name for bit, name in USN_REASON_FLAGS if mask & bit]


def parse_usn_raw(path: Path) -> tuple[dict[int, list[UsnEvent]], dict]:
    events_by_entry: dict[int, list[UsnEvent]] = defaultdict(list)
    earliest_create_by_entry: dict[int, UsnEvent] = {}
    meta = {
        "total_events": 0,
        "skipped_zero_bytes": 0,
        "earliest_ns": None,
        "latest_ns": None,
        "versions_seen": set(),
    }

    buf = bytearray()
    chunk_size = 1024 * 1024

    with path.open("rb") as fh:
        eof = False
        while True:
            if not eof and len(buf) < 65536:
                data = fh.read(chunk_size)
                if not data:
                    eof = True
                elif not buf and not data.strip(b"\x00"):
                    meta["skipped_zero_bytes"] += len(data)
                    continue
                else:
                    buf.extend(data)

            pos = 0
            limit = len(buf)
            while pos + 8 <= limit:
                rec_len = struct.unpack_from("<I", buf, pos)[0]
                if rec_len == 0:
                    pos += 8
                    meta["skipped_zero_bytes"] += 8
                    continue
                if rec_len < 60 or rec_len > 4096 or (rec_len % 8) != 0:
                    pos += 8
                    continue
                if pos + rec_len > limit:
                    if eof:
                        pos = limit
                    break

                major, minor = struct.unpack_from("<HH", buf, pos + 4)
                if major not in (2, 3) or minor != 0:
                    pos += 8
                    continue

                if major == 2:
                    f_ref, p_ref = struct.unpack_from("<QQ", buf, pos + 0x08)
                    entry_num = f_ref & 0x0000FFFFFFFFFFFF
                    seq_num = (f_ref >> 48) & 0xFFFF
                    parent_entry = p_ref & 0x0000FFFFFFFFFFFF
                    usn = struct.unpack_from("<q", buf, pos + 0x18)[0]
                    ft = struct.unpack_from("<Q", buf, pos + 0x20)[0]
                    reason_mask = struct.unpack_from("<I", buf, pos + 0x28)[0]
                    fn_len, fn_off = struct.unpack_from("<HH", buf, pos + 0x38)
                    min_fn_off = 0x3C
                else:
                    f_lo = struct.unpack_from("<Q", buf, pos + 0x08)[0]
                    p_lo = struct.unpack_from("<Q", buf, pos + 0x18)[0]
                    entry_num = f_lo & 0x0000FFFFFFFFFFFF
                    seq_num = (f_lo >> 48) & 0xFFFF
                    parent_entry = p_lo & 0x0000FFFFFFFFFFFF
                    usn = struct.unpack_from("<q", buf, pos + 0x28)[0]
                    ft = struct.unpack_from("<Q", buf, pos + 0x30)[0]
                    reason_mask = struct.unpack_from("<I", buf, pos + 0x38)[0]
                    fn_len, fn_off = struct.unpack_from("<HH", buf, pos + 0x48)
                    min_fn_off = 0x4C

                if fn_off < min_fn_off or fn_off + fn_len > rec_len:
                    pos += 8
                    continue

                ts_ns = filetime_to_ns(ft)
                if ts_ns is None:
                    pos += rec_len
                    continue

                fname = buf[pos + fn_off : pos + fn_off + fn_len].decode("utf-16-le", errors="replace")
                reasons = decode_usn_reasons(reason_mask)
                ev = UsnEvent(entry_num, seq_num, parent_entry, usn, ts_ns, reason_mask, reasons, fname)

                meta["total_events"] += 1
                meta["versions_seen"].add(f"v{major}")
                if meta["earliest_ns"] is None or ts_ns < meta["earliest_ns"]:
                    meta["earliest_ns"] = ts_ns
                if meta["latest_ns"] is None or ts_ns > meta["latest_ns"]:
                    meta["latest_ns"] = ts_ns

                if "FILE_CREATE" in reasons:
                    prev = earliest_create_by_entry.get(entry_num)
                    if prev is None or ts_ns < prev.timestamp_ns:
                        earliest_create_by_entry[entry_num] = ev

                bucket = events_by_entry[entry_num]
                if len(bucket) < _MAX_EVENTS_PER_ENTRY:
                    bucket.append(ev)

                pos += rec_len

            del buf[:pos]
            if eof and not buf:
                break
            if eof and len(buf) < 60:
                break

    # Ensure earliest FILE_CREATE is always present even for very active files
    for entry_num, create_ev in earliest_create_by_entry.items():
        bucket = events_by_entry[entry_num]
        if all(e.usn != create_ev.usn for e in bucket):
            bucket.insert(0, create_ev)

    meta["versions_seen"] = sorted(meta["versions_seen"])
    return events_by_entry, meta