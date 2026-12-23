"""Synthetic binary parser tests for raw $MFT, $UsnJrnl:$J, $LogFile, and malformed CSVs."""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parent.parent / "engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from models import FILETIME_EPOCH_DIFF_100NS, iso_to_ns, ns_to_iso
from parsers.csv_adapter import parse_mft_csv
from parsers.logfile_parser import parse_logfile_raw
from parsers.mft_parser import parse_mft_raw
from parsers.usn_parser import _MAX_EVENTS_PER_ENTRY, parse_usn_raw


def _iso_to_ft(iso: str) -> int:
    ns = iso_to_ns(iso)
    assert ns is not None
    return (ns // 100) + FILETIME_EPOCH_DIFF_100NS


def _build_resident_attr(attr_type: int, payload: bytes) -> bytes:
    header_size = 24
    total_len = (header_size + len(payload) + 7) & ~7
    buf = bytearray(total_len)
    struct.pack_into("<II", buf, 0, attr_type, total_len)
    buf[8] = 0  # resident
    buf[9] = 0  # unnamed
    struct.pack_into("<IH", buf, 0x10, len(payload), header_size)
    buf[header_size : header_size + len(payload)] = payload
    return bytes(buf)


def _build_fn_payload(parent_entry: int, name: str, ns_flag: int, c_iso: str) -> bytes:
    name_utf16 = name.encode("utf-16-le")
    ft = _iso_to_ft(c_iso)
    payload = bytearray(0x42 + len(name_utf16))
    parent_ref = (1 << 48) | parent_entry
    struct.pack_into("<Q", payload, 0, parent_ref)
    struct.pack_into("<4Q", payload, 8, ft, ft, ft, ft)
    struct.pack_into("<Q", payload, 0x30, 4096)  # real size
    payload[0x40] = len(name)
    payload[0x41] = ns_flag
    payload[0x42:] = name_utf16
    return bytes(payload)


def test_parse_mft_raw_applies_fixup_and_prefers_win32_fn(tmp_path: Path):
    si_c = "2019-01-01T00:00:00.0000000Z"
    fn_c = "2026-05-10T14:22:09.4812031Z"

    buf = bytearray(1024)
    buf[0:4] = b"FILE"
    usa_off = 0x30
    usa_cnt = 3  # 1 USN word + 2 sector-end original words
    first_attr = 0x38
    struct.pack_into("<HH", buf, 0x04, usa_off, usa_cnt)
    struct.pack_into("<Q", buf, 0x08, 123456)  # LSN
    struct.pack_into("<H", buf, 0x10, 4)       # sequence number
    struct.pack_into("<H", buf, 0x14, first_attr)
    struct.pack_into("<H", buf, 0x16, 0x01)    # in-use file
    struct.pack_into("<I", buf, 0x1C, 1024)    # allocated size
    struct.pack_into("<I", buf, 0x2C, 42)      # entry number

    si_ft = _iso_to_ft(si_c)
    si_payload = struct.pack("<4Q", si_ft, si_ft, si_ft, si_ft) + b"\x00" * 16
    dos_fn = _build_fn_payload(5, "LONGFI~1.EXE", 2, fn_c)  # DOS 8.3 (namespace 2)
    win32_fn = _build_fn_payload(5, "LongFileName.exe", 1, fn_c)  # Win32 (namespace 1)

    attrs = (
        _build_resident_attr(0x10, si_payload)
        + _build_resident_attr(0x30, dos_fn)
        + _build_resident_attr(0x30, win32_fn)
        + struct.pack("<I", 0xFFFFFFFF)
    )
    buf[first_attr : first_attr + len(attrs)] = attrs

    # Apply USA fixup encoding (store original sector-end bytes in USA array, write USN token)
    usn_token = b"\xAB\xCD"
    orig_s1 = bytes(buf[510:512])
    orig_s2 = bytes(buf[1022:1024])
    buf[usa_off : usa_off + 6] = usn_token + orig_s1 + orig_s2
    buf[510:512] = usn_token
    buf[1022:1024] = usn_token

    mft_path = tmp_path / "$MFT"
    mft_path.write_bytes(buf)

    records, meta = parse_mft_raw(mft_path)
    assert meta["bad_fixups"] == 0
    assert len(records) == 1
    rec = records[0]
    assert rec.entry_number == 42
    assert rec.seq_number == 4
    assert rec.file_name == "LongFileName.exe"
    assert rec.fn_namespace == 1
    assert ns_to_iso(rec.si.created_ns) == si_c
    assert ns_to_iso(rec.fn.created_ns) == fn_c


def _build_usn_record(major: int, entry_num: int, usn: int, ts_iso: str, reason: int, name: str) -> bytes:
    fn_bytes = name.encode("utf-16-le")
    fn_off = 0x3C if major == 2 else 0x4C
    rec_len = (fn_off + len(fn_bytes) + 7) & ~7
    buf = bytearray(rec_len)
    ft = _iso_to_ft(ts_iso)
    file_ref = (1 << 48) | entry_num
    parent_ref = (1 << 48) | 5

    struct.pack_into("<IHH", buf, 0, rec_len, major, 0)
    if major == 2:
        struct.pack_into("<QQ", buf, 0x08, file_ref, parent_ref)
        struct.pack_into("<qQ", buf, 0x18, usn, ft)
        struct.pack_into("<I", buf, 0x28, reason)
        struct.pack_into("<HH", buf, 0x38, len(fn_bytes), fn_off)
    else:
        struct.pack_into("<QQ", buf, 0x08, file_ref, 0)
        struct.pack_into("<QQ", buf, 0x18, parent_ref, 0)
        struct.pack_into("<qQ", buf, 0x28, usn, ft)
        struct.pack_into("<I", buf, 0x38, reason)
        struct.pack_into("<HH", buf, 0x48, len(fn_bytes), fn_off)
    buf[fn_off : fn_off + len(fn_bytes)] = fn_bytes
    return bytes(buf)


def test_parse_usn_raw_decodes_v2_v3_and_retains_earliest_file_create(tmp_path: Path):
    chunks = [b"\x00" * 65536]  # leading sparse zeros

    # Push more than _MAX_EVENTS_PER_ENTRY events before placing an even earlier FILE_CREATE
    for i in range(_MAX_EVENTS_PER_ENTRY + 10):
        ts = f"2026-05-10T12:{i // 60:02d}:{i % 60:02d}.0000000Z"
        reason = 0x8000 if i == 0 else 0x0001  # first is BASIC_INFO_CHANGE, rest DATA_OVERWRITE
        major = 2 if i % 2 == 0 else 3
        chunks.append(_build_usn_record(major, 777, 1000 + i * 64, ts, reason, "active.exe"))

    # Add an earlier FILE_CREATE record at the tail (out of order) to confirm retention
    early_create_iso = "2026-05-10T08:00:00.0000000Z"
    chunks.append(_build_usn_record(3, 777, 500, early_create_iso, 0x0100, "active.exe"))

    usn_path = tmp_path / "$J"
    usn_path.write_bytes(b"".join(chunks))

    events_map, meta = parse_usn_raw(usn_path)
    assert meta["skipped_zero_bytes"] >= 65536
    assert meta["versions_seen"] == ["v2", "v3"]
    assert 777 in events_map

    entry_events = events_map[777]
    assert any("BASIC_INFO_CHANGE" in e.reasons for e in entry_events)
    assert entry_events[0].usn == 500
    assert "FILE_CREATE" in entry_events[0].reasons
    assert ns_to_iso(entry_events[0].timestamp_ns) == early_create_iso


def _build_rcrd_page(lsn: int) -> bytes:
    page = bytearray(4096)
    page[0:4] = b"RCRD"
    usa_off = 0x28
    usa_cnt = 9  # 1 USN word + 8 sector-end words for 4096-byte page
    struct.pack_into("<HH", page, 4, usa_off, usa_cnt)
    struct.pack_into("<Q", page, 0x10, lsn)
    usn_token = b"\x11\x22"
    page[usa_off : usa_off + 2] = usn_token
    for i in range(1, usa_cnt):
        page[i * 512 - 2 : i * 512] = usn_token
    return bytes(page)


def test_parse_logfile_raw_counts_pages_and_lsn_bounds(tmp_path: Path):
    rstr = b"RSTR" + b"\x00" * 4092
    rcrd1 = _build_rcrd_page(100_000)
    rcrd2 = _build_rcrd_page(250_000)

    log_path = tmp_path / "$LogFile"
    log_path.write_bytes(rstr + rcrd1 + rcrd2)

    data = parse_logfile_raw(log_path)
    assert data.page_count == 3
    assert data.has_rstr is True
    assert data.valid_rcrd_pages == 2
    assert data.corrupt_fixups == 0
    assert data.min_lsn == 100_000
    assert data.max_lsn == 250_000


def test_parse_mft_csv_survives_invalid_utf8_and_truncated_rows(tmp_path: Path):
    raw = (
        b"EntryNumber,SequenceNumber,FileName,ParentPath,Created0x10,Created0x30\n"
        b"10,1," + b"A" * 700 + b",\\Users\\Demo,2026-05-10T00:00:00Z,2026-05-10T00:00:00Z\n"
        b"bad_int,1,broken.txt\n"
        b"11,1,utf8_\xff\xfe.txt,\\Temp,2026-05-10T00:00:00Z\n"
    )
    csv_path = tmp_path / "dirty_mft.csv"
    csv_path.write_bytes(raw)

    records, meta = parse_mft_csv(csv_path)
    assert meta["parsed_records"] == 2
    assert len(records[0].file_name) == 512  # safely clipped
    assert records[1].entry_number == 11

