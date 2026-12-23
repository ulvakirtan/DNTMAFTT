"""Tests for exact timestamp conversions, bounds checking, and SHA-256 hashing."""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parent.parent / "engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from models import (
    FILETIME_EPOCH_DIFF_100NS,
    MAX_FILETIME_100NS,
    filetime_to_ns,
    iso_to_ns,
    ns_to_iso,
    sha256_file,
)


def test_filetime_round_trip_preserves_exact_100ns_ticks():
    iso = "2026-05-10T14:22:09.4812031Z"
    ns = iso_to_ns(iso)
    assert ns is not None
    assert ns % 100 == 0
    ft = (ns // 100) + FILETIME_EPOCH_DIFF_100NS
    assert filetime_to_ns(ft) == ns
    assert ns_to_iso(ns) == iso

    # Non-drift check on a distinct trailing tick
    ft_tick = ft + 7
    assert filetime_to_ns(ft_tick) == ns + 700
    assert ns_to_iso(filetime_to_ns(ft_tick)) == "2026-05-10T14:22:09.4812038Z"


def test_iso_to_ns_handles_timezone_offsets():
    # +05:30 IST should convert to exact UTC equivalent
    ns_ist = iso_to_ns("2026-05-10T19:52:09.4812031+05:30")
    ns_utc = iso_to_ns("2026-05-10T14:22:09.4812031Z")
    assert ns_ist is not None
    assert ns_ist == ns_utc

    ns_neg = iso_to_ns("2026-05-10T10:22:09.0000000-04:00")
    assert ns_neg == iso_to_ns("2026-05-10T14:22:09.0000000Z")


def test_invalid_strings_and_out_of_range_filetimes():
    for bad in (None, "", "   ", "none", "NULL", "n/a", "NaN", "not-a-timestamp", "2026-99-99T00:00:00Z"):
        assert iso_to_ns(bad) is None

    for bad_ft in (None, 0, -1, -999999, MAX_FILETIME_100NS + 1, 2**64 - 1, True):
        assert filetime_to_ns(bad_ft) is None

    assert ns_to_iso(None) is None
    assert ns_to_iso(True) is None


def test_sha256_file_matches_hashlib(tmp_path: Path):
    payload = b"NTFS forensic evidence payload " * 1024
    f = tmp_path / "evidence.bin"
    f.write_bytes(payload)
    assert sha256_file(f, chunk_size=4096) == hashlib.sha256(payload).hexdigest()

