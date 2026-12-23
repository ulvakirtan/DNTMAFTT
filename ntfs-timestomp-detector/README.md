# NTFS Timestamp Manipulation Detector

A local-first **MERN stack + Python 3.10+** forensic workbench for detecting NTFS timestamp manipulation (**MITRE ATT&CK [T1070.006 — Timestomp](https://attack.mitre.org/techniques/T1070/006/)**). Analysts upload 1–3 NTFS artifacts (`$MFT`, `$UsnJrnl:$J`, `$LogFile`, or compatible CSV exports), and the backend hashes uploads with SHA-256, runs the standard-library Python correlation engine, stores paginated findings in MongoDB, and presents an interactive severity dashboard with offline HTML/CSV/JSON reports and a SHA-256 integrity manifest. **Option A design: zero blockchain, zero Solidity, zero Web3 dependencies.**

---

## Architecture

```text
+-----------------------+       +----------------------------------+       +-------------------------+
|  React + Vite Client  | ----> |  Express API (Node.js + ESM)     | ----> |  Python 3.10+ Engine    |
|  - Centred DropZone   |  HTTP |  - Helmet CSP & Rate Limiters    | spawn |  engine/run_scan.py     |
|  - 4-Step ScanStepper | <---- |  - Multer diskStorage (UUID)     | <---- |  - Auto format detect   |
|  - KPI & Findings     |  poll |  - Streaming SHA-256 hasher      | NDJSON|  - R1-R7 + B1 scoring   |
|  - $SI/$FN DiffDrawer |       |  - Concurrency Queue (max 2)     |       |  - HTML/CSV/JSON/SHA256 |
+-----------------------+       +----------------------------------+       +-------------------------+
                                          |                |
                                          v                v
                                 +----------------+  +---------------------+
                                 | MongoDB        |  | Local Disk Storage  |
                                 | - Scan docs    |  | - tmp_uploads/ (TTL)|
                                 | - Finding docs |  | - scan_jobs/<jobId>/|
                                 +----------------+  +---------------------+
```

---

## Key Features & Rule Matrix (`engine/rules.py`)

Scores are summed from triggered rules, clamped to `0–100`, and mapped to five severity bands. Benign modifier **`B1`** reduces false positives on Explorer copies, batch archive extractions, and Windows servicing paths, but **never overrides strong multi-artifact contradictions (`R1 + R5` or `R1 + R6`)**.

| Rule | Weight | Signal Description | Requires |
| --- | ---: | --- | --- |
| **`R1`** | `+30` | `$SI` Created (`0x10`) precedes `$FN` Created (`0x30`) by > 1 ms | `$MFT` |
| **`R2`** | `+5` / `+10` | `$SI` Modified precedes `$FN` Created (weak standalone; `+10` with `R1`/`R4`) | `$MFT` |
| **`R3`** | `+15` / `+5` | Zeroed sub-seconds or ms-truncation on `$SI` (`+5` if even 2-sec DOS archive pattern) | `$MFT` |
| **`R4`** | `+20` | `$UsnJrnl` `BASIC_INFO_CHANGE` recorded without accompanying content edits | `$UsnJrnl:$J` |
| **`R5`** | `+30` | `$SI` Created/Modified predates earliest USN `FILE_CREATE` (or USN rollback in USN-only mode) | `$MFT` + `$UsnJrnl` |
| **`R6`** | `+30` | `$LogFile` redo/undo LSN record conflicts with `$FN` or current backdated `$SI` | `$MFT` + `$LogFile` CSV |
| **`R7`** | `+15` | `$SI` Created is > 30 days older than neighbouring MFT entry cluster median | `$MFT` |
| **`B1`** | `-5` to `-15` | Benign modifier: Explorer copy batch (`-5`), archive extract (`-10`), WinSxS/servicing path (`-15`) | Context rules |

**Severity Bands:** `0–19` Clean · `20–39` Low · `40–59` Medium · `60–79` High · `80–100` Critical

---

## Supported Upload Formats & Coverage Tiers

Upload **1 to 3 files** (raw extensionless NTFS files or `.csv`, `.tsv`, `.bin`, `.raw`, `.log`, `.txt`; up to 500 MB per file).

| Uploaded Artifact(s) | Coverage Badge | Rules Run | Honest Forensic Limitation |
| --- | --- | --- | --- |
| `$MFT` + `$UsnJrnl:$J` + parsed `$LogFile` CSV | `full_multi_artifact` | `R1–R7` + `B1` | Strongest correlation; still bounded by journal rollover window |
| `$MFT` + `$UsnJrnl:$J` | `partial_mft_usn` | `R1–R5`, `R7` + `B1` | `R6` skipped without parsed `$LogFile` redo/undo CSV events |
| `$MFT` only | `partial_mft_only` | `R1–R3`, `R7` + `B1` | `R4/R5/R6` skipped — **cannot prove a file is clean** |
| `$UsnJrnl:$J` only | `partial_usn_only` | `R4`, `R5` rollback | No `$SI` vs `$FN` comparison without `$MFT` |
| Raw `$LogFile` only | `partial_logfile_header_only` | Header & LSN scan | Verifies `RSTR`/`RCRD` integrity & LSN bounds; no row-level alerts |

---

## Quick Start

### Option 1 — Local Development (Windows 11 PowerShell)

**Prerequisites:** Node.js 20+, Python 3.10+, MongoDB Community Server running locally on `127.0.0.1:27017`.

```powershell
# 1. Install root, server, and client dependencies
npm run install:all

# 2. Copy backend env config (if not already present)
Copy-Item server\.env.example server\.env

# 3. Generate sample dataset (sample_data\)
npm run sample

# 4. Run engine test suite (optional sanity check)
npm run test:engine

# 5. Start Express API (port 5000) and Vite UI (port 5173) together
npm run dev
```

Open `http://localhost:5173` and click **Try sample dataset** or drag-and-drop `sample_data\sample_mft.csv`, `sample_data\sample_usn.csv`, and `sample_data\sample_logfile.csv`.

### Option 2 — Local Development (Linux / macOS)

```bash
npm run install:all
cp -n server/.env.example server/.env
npm run sample
npm run test:engine
npm run dev
```

### Option 3 — Docker Compose (No Local Node/Python/MongoDB Needed)

```bash
docker compose up --build
```

- Web UI (Nginx + `/api` proxy): `http://localhost:5173`
- API Health Check: `http://localhost:5000/api/health`
- Persistent volumes: `mongo_data` (MongoDB) and `scan_jobs` (exported reports)

---

## REST API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | API, MongoDB connection, engine script presence, and queue stats |
| `POST` | `/api/scans` | Multipart upload (`files`, 1–3 files); returns `202` + `{ jobId, status }` |
| `POST` | `/api/scans/sample` | Copies and scans `sample_data/` trio; returns `202` + `{ jobId }` |
| `GET` | `/api/scans?page=1&limit=20` | Paginated scan history (newest first, heavy fields omitted) |
| `GET` | `/api/scans/:jobId` | Full scan metadata, progress, coverage notes, hashes, and summary |
| `GET` | `/api/scans/:jobId/findings` | Paginated findings (`page`, `limit`, `severity`, `rule`, `search`, `sort`) |
| `GET` | `/api/scans/:jobId/export/:fmt` | Download `csv`, `json`, `html`, or `manifest` (`Content-Disposition: attachment`) |
| `DELETE` | `/api/scans/:jobId` | Delete `Scan`, all linked `Finding` docs, and `scan_jobs/<jobId>/` |

---

## Validation & Benchmarks

Reproduce tests, security QA checks, ablation metrics, and scale benchmarks from the repository root:

```powershell
npm run test:engine    # pytest -v (21 unit, binary parser, CLI, and XSS tests)
npm run test:qa        # Edge-case & security QA against http://127.0.0.1:5000
npm run bench          # Synthetic 10k / 50k CSV speed, RAM, Precision/Recall/F1
npm run eval:sample    # Ablation comparison on sample_data/
```

### Measured Synthetic Engine Benchmark (`tests/benchmark_engine.py`, 2% seeded anomalies)

| Rows | Time (s) | Peak RAM (MB) | Precision | Recall | F1 | FPR |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10,000 | 5.32 | 10.6 | 1.000 | 1.000 | 1.000 | 0.0000 |
| 50,000 | 25.46 | 54.0 | 1.000 | 1.000 | 1.000 | 0.0000 |

### Measured Sample Ablation (`lab/evaluate.py` on `sample_data/`)

| Configuration | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline 1 (`R1` only) | 2 | 0 | 7 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| Baseline 2 (`R1+R2`, no `B1`) | 2 | 6 | 1 | 0 | 0.250 | 1.000 | 0.400 | 0.857 |
| **Proposed Engine (`R1–R7 + B1`, ≥40)** | **2** | **0** | **7** | **0** | **1.000** | **1.000** | **1.000** | **0.000** |

For real Windows NTFS collection inside an isolated VM, follow [lab/README_VM_LAB.md](lab/README_VM_LAB.md).

---

## Known Limitations

- **No blockchain / external anchoring:** Option A provides local tamper-evidence via SHA-256 baseline hashing and `manifest.json`, not immutable third-party timestamping.
- **`$LogFile` circular buffer rollover:** Because NTFS `$LogFile` is a fixed-size circular journal, older timestamp rewrite records are overwritten on busy volumes.
- **Raw `$LogFile` header-only mode:** Uploading a raw `$LogFile` checks `RSTR`/`RCRD` page fixups and LSN range only; rule `R6` requires parsed redo/undo CSV events (e.g., from `LogFileParser`).
- **Kernel-level timestomping (e.g., `SetMACE`):** Tools that modify `$SI`, `$FN`, `$UsnJrnl`, and `$LogFile` synchronously at the kernel layer leave no internal contradiction and require an external baseline snapshot or off-host telemetry to detect.
- **In-memory Python parsing:** Volumes with multi-GB `$MFT` files will trigger a peak RSS warning (`>= 512 MiB`); swap the parser for streaming `dissect.ntfs` + DuckDB for enterprise-scale disk images.

---

## Future Scope (Non-Blockchain)

- **Ed25519 detached report signatures & RFC 3161 trusted timestamping** for cryptographic non-repudiation of exported manifests without blockchain overhead.
- **Streaming `dissect.ntfs` / DuckDB backend** for multi-GB `$MFT` and `$UsnJrnl:$J` images.
- **External baseline snapshot diffing** (comparing live `$MFT` state against prior golden captures to catch kernel-level tools).

See [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) for a crisp 5-minute presentation walkthrough.
