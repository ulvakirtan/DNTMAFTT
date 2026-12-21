"""Raw $LogFile RSTR/RCRD page and LSN coverage scanner."""
from __future__ import annotations

import struct
from pathlib import Path

from models import LogFileData

_PAGE_SIZE = 4096


def _valid_fixup(page: bytes) -> bool:
    if len(page) < 48:
        return False
    usa_offset, usa_count = struct.unpack_from("<HH", page, 4)
    if usa_count < 2 or usa_offset + usa_count * 2 > len(page):
        return False
    usa = page[usa_offset : usa_offset + 2]
    for index in range(1, usa_count):
        sector_end = index * 512 - 2
        if sector_end + 2 > len(page):
            return False
        if page[sector_end : sector_end + 2] != usa:
            return False
    return True


def parse_logfile_raw(path: Path) -> LogFileData:
    data = LogFileData(source_mode="raw_header_scan")
    with path.open("rb") as fh:
        while True:
            page = fh.read(_PAGE_SIZE)
            if len(page) < _PAGE_SIZE:
                break
            data.page_count += 1
            magic = page[:4]
            if magic == b"RSTR":
                data.has_rstr = True
                continue
            if magic != b"RCRD":
                continue
            if not _valid_fixup(page):
                data.corrupt_fixups += 1
                continue
            data.valid_rcrd_pages += 1
            lsn = struct.unpack_from("<Q", page, 0x10)[0]
            if lsn:
                data.min_lsn = lsn if data.min_lsn is None else min(data.min_lsn, lsn)
                data.max_lsn = lsn if data.max_lsn is None else max(data.max_lsn, lsn)

    if data.page_count == 0:
        data.notes.append("No complete 4 KiB $LogFile pages found")
    elif data.valid_rcrd_pages == 0:
        data.notes.append("No valid RCRD pages with intact USA fixups found")
    elif data.min_lsn is None:
        data.notes.append("RCRD pages found but no non-zero LSN values were decoded")
    return data
