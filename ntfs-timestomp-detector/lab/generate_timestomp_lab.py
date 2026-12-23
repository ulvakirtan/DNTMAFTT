"""Generate harmless simulated $SI timestomp test files inside an isolated VM LabTest folder.

Uses Windows kernel32.SetFileTime via ctypes ONLY on freshly created dummy .txt/.bin files
inside --lab-dir. Enforces strict safety guards refusing system paths and any folder not
named 'LabTest' (unless --confirm-lab is passed explicitly).
"""
from __future__ import annotations

import argparse
import csv
import ctypes
import sys
from datetime import datetime, timezone
from pathlib import Path

FILETIME_EPOCH_DIFF_100NS = 116_444_736_000_000_000

_FORBIDDEN_DIRS = {
    "windows",
    "system32",
    "syswow64",
    "program files",
    "program files (x86)",
    "programdata",
    "etc",
    "usr",
    "bin",
    "sbin",
    "system",
}


def _iso_to_filetime_int(iso_utc: str) -> int:
    text = iso_utc.rstrip("Z")
    if "." in text:
        base, frac = text.split(".", 1)
        frac_ticks = int(frac.ljust(7, "0")[:7])
    else:
        base, frac_ticks = text, 0
    dt = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    delta = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
    epoch_100ns = (delta.days * 86_400 + delta.seconds) * 10_000_000 + frac_ticks
    return epoch_100ns + FILETIME_EPOCH_DIFF_100NS


def _set_file_times_windows(path: Path, created_iso: str | None, modified_iso: str | None) -> None:
    if sys.platform != "win32":
        raise RuntimeError("kernel32.SetFileTime is only supported on Windows.")

    from ctypes import wintypes

    GENERIC_WRITE = 0x40000000
    FILE_WRITE_ATTRIBUTES = 0x0100
    OPEN_EXISTING = 3
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    def _to_ft(iso: str | None):
        if iso is None:
            return None
        val = _iso_to_filetime_int(iso)
        return ctypes.byref(FILETIME(val & 0xFFFFFFFF, (val >> 32) & 0xFFFFFFFF))

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    handle = kernel32.CreateFileW(
        str(path),
        FILE_WRITE_ATTRIBUTES | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    if handle == INVALID_HANDLE_VALUE:
        raise OSError(f"CreateFileW failed for {path} (err={ctypes.get_last_error()})")

    try:
        c_ptr = _to_ft(created_iso)
        m_ptr = _to_ft(modified_iso)
        ok = kernel32.SetFileTime(handle, c_ptr, None, m_ptr)
        if not ok:
            raise OSError(f"SetFileTime failed for {path} (err={ctypes.get_last_error()})")
    finally:
        kernel32.CloseHandle(handle)


def _validate_lab_dir(lab_dir: Path, confirm_lab: bool) -> Path:
    resolved = lab_dir.resolve()
    parts_lower = {p.lower() for p in resolved.parts}
    if resolved.name.lower() in _FORBIDDEN_DIRS or (len(resolved.parts) <= 1):
        raise ValueError(f"Safety guard: refusing to run in protected/root path: {resolved}")
    if "windows" in parts_lower or "system32" in parts_lower:
        raise ValueError(f"Safety guard: refusing to run under Windows system directory: {resolved}")
    if resolved.name != "LabTest" and not confirm_lab:
        raise ValueError(
            f"Safety guard: --lab-dir must be named 'LabTest' (got '{resolved.name}'), "
            "or pass --confirm-lab explicitly inside an isolated VM."
        )
    return resolved


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create harmless simulated timestomp test files inside an isolated VM LabTest folder"
    )
    parser.add_argument("--lab-dir", required=True, help="Target isolated directory (must be named LabTest)")
    parser.add_argument("--confirm-lab", action="store_true", help="Override LabTest folder name check")
    args = parser.parse_args()

    lab_dir = _validate_lab_dir(Path(args.lab_dir), args.confirm_lab)
    attack_dir = lab_dir / "attack_timestomp"
    attack_dir.mkdir(parents=True, exist_ok=True)

    truth_path = lab_dir / "ground_truth.csv"
    write_header = not truth_path.exists()

    cases = [
        # (filename, category, si_created, si_modified)
        ("zero_subsec_1.bin", "attack_zero_subsec", "2019-01-01T00:00:00.0000000Z", "2019-01-01T00:00:00.0000000Z"),
        ("zero_subsec_2.txt", "attack_zero_subsec", "2020-06-15T12:30:00.0000000Z", "2020-06-15T12:30:00.0000000Z"),
        ("zero_subsec_3.bin", "attack_zero_subsec", "2021-09-01T08:00:00.0000000Z", "2021-09-01T08:00:00.0000000Z"),
        ("ms_trunc_1.bin",    "attack_full_backdate", "2021-04-12T07:20:15.1230000Z", "2021-04-12T07:20:15.4560000Z"),
        ("ms_trunc_2.txt",    "attack_full_backdate", "2022-02-02T11:11:11.5000000Z", "2022-02-02T11:11:11.5000000Z"),
        ("created_only_1.txt", "attack_created_only", "2022-03-14T08:15:30.0000000Z", None),
        ("created_only_2.bin", "attack_created_only", "2020-11-20T18:45:00.0000000Z", None),
        ("created_only_3.txt", "attack_created_only", "2023-01-05T03:10:00.2500000Z", None),
    ]

    with truth_path.open("a", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        if write_header:
            writer.writerow(["file_path", "file_name", "label", "category", "recorded_utc"])

        for fname, category, si_c, si_m in cases:
            fpath = attack_dir / fname
            fpath.write_text(f"Harmless MITRE T1070.006 lab marker ({category}): {fname}\n", encoding="utf-8")
            _set_file_times_windows(fpath, si_c, si_m)
            now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")
            writer.writerow([str(fpath), fname, "attack", category, now_utc])

    print(f"Generated {len(cases)} simulated timestomp dummy files under: {attack_dir}")
    print(f"Ground truth updated: {truth_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

