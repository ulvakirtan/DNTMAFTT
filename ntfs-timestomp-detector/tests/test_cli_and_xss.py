"""End-to-end CLI, manifest SHA-256 verification, exit code 2, and XSS escaping tests."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ENGINE_DIR = REPO_ROOT / "engine"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_cli_sample_trio_outputs_and_manifest_hashes(tmp_path: Path):
    sample_dir = tmp_path / "samples"
    out_dir = tmp_path / "out"

    subprocess.run(
        [sys.executable, str(ENGINE_DIR / "make_sample_csv.py"), "--out-dir", str(sample_dir)],
        check=True,
    )

    res = subprocess.run(
        [
            sys.executable,
            str(ENGINE_DIR / "run_scan.py"),
            "--inputs",
            str(sample_dir / "sample_mft.csv"),
            str(sample_dir / "sample_usn.csv"),
            str(sample_dir / "sample_logfile.csv"),
            "--out-dir",
            str(out_dir),
            "--job-id",
            "cli-sample-001",
            "--progress-json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr

    progress = [json.loads(line) for line in res.stdout.splitlines() if line.strip()]
    assert [p["stage"] for p in progress if p.get("type") == "progress"] == [
        "hashing",
        "parsing",
        "parsing",
        "parsing",
        "analyzing",
        "reporting",
        "completed",
    ]

    for fname in ("results.json", "findings.csv", "report.html", "manifest.json"):
        assert (out_dir / fname).is_file()

    payload = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
    assert payload["coverage"] == "full_multi_artifact"
    assert payload["summary"]["critical"] == 1
    assert payload["summary"]["high"] == 1
    assert payload["summary"]["clean"] == 7

    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    for artifact, expected_sha in manifest["outputs"].items():
        assert _sha256(out_dir / artifact) == expected_sha


def test_cli_exit_code_2_writes_error_json(tmp_path: Path):
    bad = tmp_path / "random.txt"
    bad.write_text("plain text, not NTFS", encoding="utf-8")
    out_dir = tmp_path / "out_err"

    res = subprocess.run(
        [sys.executable, str(ENGINE_DIR / "run_scan.py"), "--inputs", str(bad), "--out-dir", str(out_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 2
    assert (out_dir / "error.json").is_file()
    err = json.loads(res.stderr.strip())
    assert "No supported NTFS artifacts" in err["error"]


def test_cli_html_report_escapes_xss_filename(tmp_path: Path):
    xss_csv = tmp_path / "xss_mft.csv"
    xss_csv.write_text(
        "EntryNumber,SequenceNumber,ParentEntryNumber,FileName,ParentPath,Created0x10,LastModified0x10,LastRecordChange0x10,Created0x30,LastModified0x30,LastRecordChange0x30\n"
        '100,1,5,"<img src=x onerror=alert(1)>.exe",\\Users\\Demo,2019-01-01T00:00:00.0000000Z,2019-01-01T00:00:00.0000000Z,2019-01-01T00:00:00.0000000Z,2026-05-10T14:22:09.4812031Z,2026-05-10T14:22:09.4812031Z,2026-05-10T14:22:09.4812031Z\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_xss"
    res = subprocess.run(
        [sys.executable, str(ENGINE_DIR / "run_scan.py"), "--inputs", str(xss_csv), "--out-dir", str(out_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    html = (out_dir / "report.html").read_text(encoding="utf-8")
    assert "<img src=x" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;.exe" in html

