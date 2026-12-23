"""Tests for magic-byte and CSV-header auto-detection."""
from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parent.parent / "engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from detect_type import detect_file_type


def _make_usn_v2_bytes(file_name: str = "test.exe") -> bytes:
    fn_bytes = file_name.encode("utf-16-le")
    fn_off = 0x3C
    rec_len = (fn_off + len(fn_bytes) + 7) & ~7
    buf = bytearray(rec_len)
    struct.pack_into("<IHH", buf, 0, rec_len, 2, 0)
    struct.pack_into("<HH", buf, 0x38, len(fn_bytes), fn_off)
    buf[fn_off : fn_off + len(fn_bytes)] = fn_bytes
    return bytes(buf)


def test_detects_synthetic_mft_raw(tmp_path: Path):
    buf = bytearray(1024)
    buf[0:4] = b"FILE"
    struct.pack_into("<HH", buf, 0x04, 0x30, 3)  # valid USA offset in [0x2A, 0x80]
    p = tmp_path / "$MFT"
    p.write_bytes(buf)
    assert detect_file_type(p) == "mft_raw"


def test_detects_synthetic_logfile_raw_rcrd_and_rstr(tmp_path: Path):
    for magic in (b"RSTR", b"RCRD"):
        p = tmp_path / f"log_{magic.decode()}"
        p.write_bytes(magic + b"\x00" * 4092)
        assert detect_file_type(p) == "logfile_raw"


def test_detects_synthetic_usn_raw_after_sparse_zeros(tmp_path: Path):
    p = tmp_path / "$J"
    # Leading 128 KiB sparse zero block followed by two valid v2 records
    rec1 = _make_usn_v2_bytes("alpha.exe")
    rec2 = _make_usn_v2_bytes("beta.dll")
    p.write_bytes(b"\x00" * (128 * 1024) + rec1 + rec2)
    assert detect_file_type(p) == "usn_raw"


def test_detects_csv_headers(tmp_path: Path):
    mft_csv = tmp_path / "mft.csv"
    mft_csv.write_text("EntryNumber,SequenceNumber,FileName,Created0x10,Created0x30\n1,1,a.txt,,\n", encoding="utf-8")
    assert detect_file_type(mft_csv) == "mft_csv"

    usn_csv = tmp_path / "usn.csv"
    usn_csv.write_text("EntryNumber,UpdateSequenceNumber,UpdateTimestamp,UpdateReasons,Name\n", encoding="utf-8")
    assert detect_file_type(usn_csv) == "usn_csv"

    log_csv = tmp_path / "log.csv"
    log_csv.write_text("LSN,EntryNumber,RedoOperation,Timestamp,SI_Created_New\n", encoding="utf-8")
    assert detect_file_type(log_csv) == "logfile_csv"


def test_rejects_empty_noise_png_pdf_and_non_matching_csv(tmp_path: Path):
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    assert detect_file_type(empty) == "unknown"

    png = tmp_path / "image.png"
    png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 2048)
    assert detect_file_type(png) == "unknown"

    pdf = tmp_path / "doc.pdf"
    pdf.write_bytes(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + b"0" * 2048)
    assert detect_file_type(pdf) == "unknown"

    noise = tmp_path / "noise.bin"
    noise.write_bytes(os.urandom(8192))
    assert detect_file_type(noise) == "unknown"

    txt = tmp_path / "notes.txt"
    txt.write_text("Hello world\nNothing to see here.\n", encoding="utf-8")
    assert detect_file_type(txt) == "unknown"

    other_csv = tmp_path / "sales.csv"
    other_csv.write_text("id,customer,amount,date\n1,Acme,100,2026-01-01\n", encoding="utf-8")
    assert detect_file_type(other_csv) == "unknown"

