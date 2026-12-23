"""Raw $MFT parser with USA fixups, metadata, and path mapping."""
from __future__ import annotations

import struct
from pathlib import Path

from models import MftRecord, TimestampSet, filetime_to_ns

# Prefer Win32&DOS (3) and Win32 (1) over POSIX (0) and DOS 8.3 (2)
_NS_RANK = {3: 4, 1: 3, 0: 2, 2: 1}


def _apply_fixup(buf: bytearray) -> bool:
    if len(buf) < 0x30:
        return False
    usa_off, usa_cnt = struct.unpack_from("<HH", buf, 0x04)
    if usa_cnt < 2 or usa_off + usa_cnt * 2 > len(buf):
        return False
    usn = bytes(buf[usa_off : usa_off + 2])
    ok = True
    for i in range(1, usa_cnt):
        end = i * 512 - 2
        if end + 2 > len(buf):
            break
        if buf[end : end + 2] == usn:
            pos = usa_off + i * 2
            buf[end : end + 2] = buf[pos : pos + 2]
        else:
            ok = False
    return ok


def _resolve_paths(records: list[MftRecord]) -> None:
    nodes: dict[int, tuple[int | None, str]] = {}
    for rec in records:
        if rec.file_name:
            nodes[rec.entry_number] = (rec.parent_entry, rec.file_name)

    for rec in records:
        if not rec.file_name:
            continue
        parts = [rec.file_name]
        cur = rec.parent_entry
        visited = {rec.entry_number}
        for _ in range(32):
            if cur is None or cur in (0, 5) or cur in visited:
                break
            node = nodes.get(cur)
            if not node:
                break
            visited.add(cur)
            parent_id, name = node
            parts.append(name)
            cur = parent_id
        rec.full_path = "\\" + "\\".join(reversed(parts))


def parse_mft_raw(path: Path, max_records: int | None = None) -> tuple[list[MftRecord], dict]:
    records: list[MftRecord] = []
    meta = {
        "record_size": 1024,
        "raw_slots_seen": 0,
        "bad_fixups": 0,
        "parsed_records": 0,
    }

    with path.open("rb") as fh:
        peek = fh.read(48)
        if len(peek) >= 32 and peek[:4] == b"FILE":
            alloc = struct.unpack_from("<I", peek, 0x1C)[0]
            if alloc in (1024, 2048, 4096):
                meta["record_size"] = alloc
        fh.seek(0)

        rec_size = meta["record_size"]
        idx = 0
        while True:
            if max_records is not None and idx >= max_records:
                break
            raw = fh.read(rec_size)
            if len(raw) < rec_size:
                break
            meta["raw_slots_seen"] += 1
            cur_idx = idx
            idx += 1

            if raw[:4] != b"FILE":
                continue

            buf = bytearray(raw)
            if not _apply_fixup(buf):
                meta["bad_fixups"] += 1

            lsn = struct.unpack_from("<Q", buf, 0x08)[0]
            seq_num = struct.unpack_from("<H", buf, 0x10)[0]
            first_attr = struct.unpack_from("<H", buf, 0x14)[0]
            flags = struct.unpack_from("<H", buf, 0x16)[0]
            entry_num = struct.unpack_from("<I", buf, 0x2C)[0] if first_attr >= 0x30 else cur_idx

            si: TimestampSet | None = None
            best_fn: TimestampSet | None = None
            best_ns = -1
            best_ns_flag: int | None = None
            best_name = ""
            parent_entry: int | None = None
            parent_seq: int | None = None
            file_size: int | None = None

            off = first_attr
            while 0x20 <= off <= len(buf) - 8:
                attr_type, attr_len = struct.unpack_from("<II", buf, off)
                if attr_type == 0xFFFFFFFF or attr_len < 16 or off + attr_len > len(buf):
                    break
                non_res = buf[off + 8]
                name_len = buf[off + 9]

                if non_res == 0 and attr_len >= 24:
                    c_size = struct.unpack_from("<I", buf, off + 0x10)[0]
                    c_off = struct.unpack_from("<H", buf, off + 0x14)[0]
                    c_start = off + c_off
                    c_end = c_start + c_size
                    if c_end <= off + attr_len:
                        if attr_type == 0x10 and c_size >= 32:
                            c, m, ch, a = struct.unpack_from("<4Q", buf, c_start)
                            si = TimestampSet(
                                filetime_to_ns(c),
                                filetime_to_ns(m),
                                filetime_to_ns(ch),
                                filetime_to_ns(a),
                            )
                        elif attr_type == 0x30 and c_size >= 66:
                            p_ref = struct.unpack_from("<Q", buf, c_start)[0]
                            c, m, ch, a = struct.unpack_from("<4Q", buf, c_start + 8)
                            real_sz = struct.unpack_from("<Q", buf, c_start + 0x30)[0]
                            fn_len = buf[c_start + 0x40]
                            ns_flag = buf[c_start + 0x41]
                            raw_name = buf[c_start + 0x42 : c_start + 0x42 + fn_len * 2]
                            rank = _NS_RANK.get(ns_flag, 0)
                            if rank > best_ns:
                                best_ns = rank
                                best_ns_flag = ns_flag
                                best_name = raw_name.decode("utf-16-le", errors="replace")
                                parent_entry = p_ref & 0x0000FFFFFFFFFFFF
                                parent_seq = (p_ref >> 48) & 0xFFFF
                                best_fn = TimestampSet(
                                    filetime_to_ns(c),
                                    filetime_to_ns(m),
                                    filetime_to_ns(ch),
                                    filetime_to_ns(a),
                                )
                                if file_size is None and real_sz:
                                    file_size = real_sz
                        elif attr_type == 0x80 and name_len == 0:
                            file_size = c_size
                elif non_res == 1 and attr_type == 0x80 and name_len == 0 and attr_len >= 0x38:
                    file_size = struct.unpack_from("<Q", buf, off + 0x30)[0]

                off += attr_len

            if si is None and best_fn is None:
                continue

            records.append(
                MftRecord(
                    entry_number=entry_num,
                    seq_number=seq_num,
                    parent_entry=parent_entry,
                    parent_seq=parent_seq,
                    lsn=lsn,
                    in_use=bool(flags & 0x01),
                    is_dir=bool(flags & 0x02),
                    file_name=best_name,
                    full_path=f"\\{best_name}" if best_name else "",
                    si=si,
                    fn=best_fn,
                    fn_namespace=best_ns_flag,
                    file_size=file_size,
                )
            )

    _resolve_paths(records)
    meta["parsed_records"] = len(records)
    return records, meta