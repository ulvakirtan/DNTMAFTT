"""Automated QA edge-case & security test suite against a running local Express server.

Usage:
  python tests/qa_edge_cases.py --base-url http://127.0.0.1:5000
"""
from __future__ import annotations

import argparse
import csv
import http.client
import io
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TMP_UPLOADS = REPO_ROOT / "server" / "tmp_uploads"

_LEAK_PATTERNS = [
    re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE),
    re.compile(r"/home/\w+/"),
    re.compile(r"Traceback \(most recent call last\)", re.IGNORECASE),
    re.compile(r"\bat\s+\S+\s+\(.*:\d+:\d+\)"),  # Node stack trace frame
]


def _assert_no_leaks(body: str, label: str) -> None:
    for rx in _LEAK_PATTERNS:
        if rx.search(body):
            raise AssertionError(f"[{label}] Possible path/stack leak detected in response: {body[:300]}")


def _multipart_body(files: list[tuple[str, bytes]]) -> tuple[bytes, str]:
    boundary = "----NtfsQaBoundary7MA4YWxkTrZu0gW"
    parts: list[bytes] = []
    for filename, content in files:
        parts.append(f"--{boundary}\r\n".encode("utf-8"))
        parts.append(f'Content-Disposition: form-data; name="files"; filename="{filename}"\r\n'.encode("utf-8"))
        parts.append(b"Content-Type: application/octet-stream\r\n\r\n")
        parts.append(content)
        parts.append(b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def _request(url: str, method: str = "GET", data: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, str, dict[str, str]]:
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace"), dict(resp.headers.items())
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace"), dict(err.headers.items())


def _poll_until_done(base_url: str, job_id: str, timeout_s: float = 15.0) -> dict:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        status, body, _ = _request(f"{base_url}/api/scans/{job_id}")
        assert status == 200, f"Poll returned {status}: {body}"
        _assert_no_leaks(body, "poll")
        payload = json.loads(body)
        if payload.get("status") in ("completed", "failed"):
            return payload
        time.sleep(0.25)
    raise AssertionError(f"Scan {job_id} did not finish within {timeout_s}s")


def _cleanup_scan(base_url: str, job_id: str) -> None:
    _request(f"{base_url}/api/scans/{job_id}", method="DELETE")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Phase 6 QA edge-case checks against local server")
    parser.add_argument("--base-url", default="http://127.0.0.1:5000", help="Running API base URL")
    args = parser.parse_args()
    base = args.base_url.rstrip("/")
    parsed = urllib.parse.urlparse(base)
    created_ids: list[str] = []

    try:
        # 1. Health & security headers
        st, body, hdrs = _request(f"{base}/api/health")
        assert st == 200, f"Health failed: {st} {body}"
        _assert_no_leaks(body, "health")
        hdrs_lower = {k.lower(): v for k, v in hdrs.items()}
        assert "content-security-policy" in hdrs_lower, "Missing Helmet CSP header"
        assert "x-powered-by" not in hdrs_lower, "X-Powered-By header should be disabled"
        print("[PASS] 1. Health + Helmet CSP + X-Powered-By disabled")

        # 2. 0-byte file upload -> 400
        payload, ctype = _multipart_body([("empty.csv", b"")])
        st, body, _ = _request(f"{base}/api/scans", "POST", payload, {"Content-Type": ctype})
        assert st == 400, f"Expected 400 for 0-byte file, got {st}: {body}"
        _assert_no_leaks(body, "0-byte")
        print("[PASS] 2. 0-byte file upload rejected with clean 400")

        # 3. 4 files uploaded at once -> 400 Multer error
        four_files = [(f"f{i}.csv", b"a,b\n1,2\n") for i in range(4)]
        payload, ctype = _multipart_body(four_files)
        st, body, _ = _request(f"{base}/api/scans", "POST", payload, {"Content-Type": ctype})
        assert st == 400, f"Expected 400 for 4 files, got {st}: {body}"
        _assert_no_leaks(body, "4-files")
        print("[PASS] 3. 4-file upload rejected with clean 400")

        # 4. Random non-NTFS binary & fake CSV -> clean failed state + temp cleanup
        for fname, content in (("noise.bin", os.urandom(4096)), ("fake.csv", b"col1,col2\nhello,world\n")):
            payload, ctype = _multipart_body([(fname, content)])
            st, body, _ = _request(f"{base}/api/scans", "POST", payload, {"Content-Type": ctype})
            assert st == 202, f"Expected 202 for {fname}, got {st}: {body}"
            jid = json.loads(body)["jobId"]
            created_ids.append(jid)
            final = _poll_until_done(base, jid)
            assert final["status"] == "failed", f"Expected failed for {fname}, got {final['status']}"
            assert final.get("errorMessage"), f"Missing friendly errorMessage for {fname}"
            _assert_no_leaks(json.dumps(final), f"failed-{fname}")
        print("[PASS] 4. Random binary and fake CSV fail cleanly with user-friendly message")

        # 5. Raw path traversal attempt on /api/scans/../../etc/passwd
        conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=10)
        conn.request("GET", "/api/scans/../../etc/passwd")
        resp = conn.getresponse()
        raw_body = resp.read().decode("utf-8", errors="replace")
        conn.close()
        assert resp.status in (400, 404), f"Expected 400/404 for traversal, got {resp.status}: {raw_body}"
        _assert_no_leaks(raw_body, "traversal")

        st, body, _ = _request(f"{base}/api/scans/not-a-uuid")
        assert st == 400, f"Expected 400 for invalid UUID, got {st}: {body}"
        print("[PASS] 5. Path traversal and invalid UUID rejected cleanly")

        # 6. Malformed query strings (?limit=999999, ?severity=Invalid, regex chars .*+()
        st, body, _ = _request(f"{base}/api/scans/sample", "POST")
        assert st == 202, f"Sample scan failed: {st} {body}"
        sample_id = json.loads(body)["jobId"]
        created_ids.append(sample_id)
        sample_final = _poll_until_done(base, sample_id)
        assert sample_final["status"] == "completed", f"Sample scan failed: {sample_final}"

        st, body, _ = _request(
            f"{base}/api/scans/{sample_id}/findings?limit=999999&severity=Invalid&search={urllib.parse.quote('.*+([a-z')}&sort=bad"
        )
        assert st == 200, f"Expected 200 for malformed query, got {st}: {body}"
        _assert_no_leaks(body, "malformed-query")
        q_json = json.loads(body)
        assert q_json["limit"] <= 200, f"Expected clamped limit <= 200, got {q_json['limit']}"
        assert q_json["items"] == [], f"Expected empty items for invalid severity/regex, got {q_json['items']}"
        print("[PASS] 6. Malformed query strings clamped safely with no ReDoS/crash")

        # 7. XSS & CSV formula-injection filenames
        evil_csv = (
            "EntryNumber,SequenceNumber,ParentEntryNumber,FileName,ParentPath,"
            "Created0x10,LastModified0x10,LastRecordChange0x10,"
            "Created0x30,LastModified0x30,LastRecordChange0x30\n"
            '200,1,5,"<script>alert(1)</script>.exe",\\Users\\Demo,'
            "2019-01-01T00:00:00.0000000Z,2019-01-01T00:00:00.0000000Z,2019-01-01T00:00:00.0000000Z,"
            "2026-05-10T14:22:09.4812031Z,2026-05-10T14:22:09.4812031Z,2026-05-10T14:22:09.4812031Z\n"
            '201,1,5,"=CMD|\'/C calc\'!A0.exe",\\Users\\Demo,'
            "2019-01-01T00:00:00.0000000Z,2019-01-01T00:00:00.0000000Z,2019-01-01T00:00:00.0000000Z,"
            "2026-05-10T14:22:09.4812031Z,2026-05-10T14:22:09.4812031Z,2026-05-10T14:22:09.4812031Z\n"
        ).encode("utf-8")

        payload, ctype = _multipart_body([("evil_mft.csv", evil_csv)])
        st, body, _ = _request(f"{base}/api/scans", "POST", payload, {"Content-Type": ctype})
        assert st == 202, f"Evil CSV upload failed: {st} {body}"
        evil_id = json.loads(body)["jobId"]
        created_ids.append(evil_id)
        evil_final = _poll_until_done(base, evil_id)
        assert evil_final["status"] == "completed", f"Evil CSV scan failed: {evil_final}"

        st_html, html_body, _ = _request(f"{base}/api/scans/{evil_id}/export/html")
        assert st_html == 200
        assert "<script>alert(1)</script>" not in html_body, "XSS payload was NOT escaped in report.html!"
        assert "&lt;script&gt;alert(1)&lt;/script&gt;.exe" in html_body

        st_csv, csv_body, _ = _request(f"{base}/api/scans/{evil_id}/export/csv")
        assert st_csv == 200
        rows = list(csv.DictReader(io.StringIO(csv_body)))
        cmd_row = next((r for r in rows if "calc" in (r.get("FileName") or "")), None)
        assert cmd_row is not None, "Formula filename row missing from findings.csv"
        assert cmd_row["FileName"].startswith("'="), f"CSV formula not neutralized: {cmd_row['FileName']!r}"
        print("[PASS] 7. XSS escaped in report.html and formula neutralized in findings.csv")

    finally:
        for jid in created_ids:
            _cleanup_scan(base, jid)

    # 8. Confirm tmp_uploads/ is empty
    leftover = [p for p in TMP_UPLOADS.rglob("*") if p.is_file()] if TMP_UPLOADS.exists() else []
    assert not leftover, f"Leftover temp upload files found: {leftover}"
    print("[PASS] 8. tmp_uploads/ is completely empty after QA run")
    print("\nALL PHASE 6 QA EDGE-CASE CHECKS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

