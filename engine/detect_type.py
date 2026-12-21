"""Magic-byte and CSV-header auto-detection."""
from __future__ import annotations

import csv
import io
import struct
from pathlib import Path

_ZERO_64K = b"\x00" * 65536


def _looks_like_usn_record(buf: bytes, offset: int) -> bool:
    if offset + 60 > len(buf):
        return False
    rec_len = struct.unpack_from("<I", buf, offset)[0]
    if rec_len < 60 or rec_len > 4096 or (rec_len % 8) != 0:
        return False
    if offset + rec_len > len(buf):
        return False
    major, minor = struct.unpack_from("<HH", buf, offset + 4)
    if major not in (2, 3) or minor != 0:
        return False
    fn_len_off = 0x38 if major == 2 else 0x48
    min_fn_off = 0x3C if major == 2 else 0x4C
    if offset + fn_len_off + 4 > len(buf):
        return False
    fn_len, fn_off = struct.unpack_from("<HH", buf, offset + fn_len_off)
    return fn_off >= min_fn_off and fn_off + fn_len <= rec_len


def _probe_usn_raw(path: Path, max_scan_bytes: int = 64 * 1024 * 1024) -> bool:
    scanned = 0
    with path.open("rb") as fh:
        while scanned < max_scan_bytes:
            chunk = fh.read(65536)
            if not chunk:
                break
            scanned += len(chunk)
            if chunk == _ZERO_64K or not chunk.strip(b"\x00"):
                continue
            # First non-zero byte aligned down to 8-byte boundary
            first_nz = len(chunk) - len(chunk.lstrip(b"\x00"))
            start = (first_nz // 8) * 8
            for off in range(start, min(len(chunk) - 60, start + 4096), 8):
                if _looks_like_usn_raw_at(chunk, off):
                    return True
            break
    return False


def _looks_like_usn_raw_at(buf: bytes, offset: int) -> bool:
    if not _looks_like_usn_record(buf, offset):
        return False
    # Check adjacent record if present to reduce false matches on random binary data
    rec_len = struct.unpack_from("<I", buf, offset)[0]
    nxt = offset + rec_len
    if nxt + 60 <= len(buf) and struct.unpack_from("<I", buf, nxt)[0] != 0:
        return _looks_like_usn_record(buf, nxt)
    return True


def _probe_csv_header(head: bytes) -> str | None:
    if b"\x00" in head[:512]:
        return None
    try:
        text = head.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError:
        return None
    first_line = text.splitlines()[0] if text.splitlines() else ""
    if "," not in first_line and "\t" not in first_line:
        return None
    delim = "\t" if first_line.count("\t") > first_line.count(",") else ","
    cols = {c.strip().lower().replace(" ", "_") for c in next(csv.reader(io.StringIO(first_line), delimiter=delim), [])}
    if not cols:
        return None

    mft_markers = {"created0x10", "si_created", "sicreated"}
    if cols & mft_markers and (cols & {"entrynumber", "mft_entry", "entry"}):
        return "mft_csv"

    usn_markers = {"updatereasons", "update_reasons", "reason"}
    if cols & usn_markers and (cols & {"updatetimestamp", "timestamp"}):
        return "usn_csv"

    log_markers = {"redooperation", "undooperation", "operation", "logfile_op"}
    if "lsn" in cols and (cols & log_markers):
        return "logfile_csv"

    return None


def detect_file_type(path: Path) -> str:
    if not path.is_file() or path.stat().st_size == 0:
        return "unknown"

    with path.open("rb") as fh:
        head = fh.read(4096)

    if len(head) >= 48 and head[:4] in (b"FILE", b"BAAD"):
        usa_off = struct.unpack_from("<H", head, 0x04)[0]
        if 0x2A <= usa_off <= 0x80:
            return "mft_raw"

    if len(head) >= 64 and head[:4] in (b"RSTR", b"RCRD"):
        return "logfile_raw"

    csv_type = _probe_csv_header(head)
    if csv_type:
        return csv_type

    if _probe_usn_raw(path):
        return "usn_raw"

    return "unknown"