# 5-Minute Live Evaluation Demo Script

**Target Audience:** Evaluators, faculty, or security engineers  
**Goal:** Demonstrate honest, multi-artifact NTFS timestomp detection (MITRE ATT&CK **T1070.006**) from upload to SHA-256 report verification in under 5 minutes.

## Pre-Demo Checklist (30 seconds before presenting)

```powershell
cd "c:\Users\kirta\OneDrive\Desktop\DNTMAFTT\ntfs-timestomp-detector"
npm run sample
npm run dev
```

Open `http://localhost:5173` at 100% zoom with DevTools closed (keep a PowerShell terminal ready on the side).

---

## 1. Problem Statement & `$SI` vs `$FN` Concept (0:00 – 0:45)

- **Say:** "Attackers hide malware execution by backdating file timestamps — MITRE ATT&CK **T1070.006 (Timestomp)**. Windows NTFS stores timestamps in two key attributes inside `$MFT`: `$STANDARD_INFORMATION` (`$SI`, `0x10`), which user-mode APIs like `SetFileTime` can overwrite, and `$FILE_NAME` (`$FN`, `0x30`), which the kernel normally updates."
- **Say:** "Simple tools that only check `$SI Modified < $FN Created` generate huge false-positive rates on normal Explorer copies and ZIP extractions. This app uses **Option A — local MongoDB + a standard-library Python engine, zero blockchain** — to correlate `$MFT`, `$UsnJrnl:$J`, and `$LogFile` with benign filtering."

## 2. Centred Upload & Live `ScanStepper` (0:45 – 1:45)

- Show the clean centred upload card on `/`.
- Drag and drop all 3 files from `sample_data\`:
  - `sample_mft.csv`
  - `sample_usn.csv`
  - `sample_logfile.csv`
- Point out the format chips, file sizes, and remove (`×`) buttons, then click **Analyse File**.
- Narrate the **4-step `ScanStepper`**: SHA-256 hashing → format detection → parsing & correlation → scoring & report generation.

## 3. Inspect `update.exe` (`DiffDrawer`) & Benign Filtering (1:45 – 3:00)

- On the results dashboard, highlight:
  - **Coverage pill:** `Full Multi-Artifact` (`T1070.006`), runtime, and `$UsnJrnl` window + `$LogFile` LSN range.
  - **KPI cards:** `Total Records: 9`, `Critical: 1`, `High: 1`, `Clean: 7`.
- Click **`update.exe`** (`Critical`, `100`) to open the **`DiffDrawer`**:
  - Point out `$SI Created` (`2019-01-01...0000000Z`, flagged `.0000000 zeroed sub-sec`) vs `$FN Created` (`2026-05-10...4812031Z`).
  - Point out all 6 triggered rules (`R1`, `R2`, `R3`, `R4`, `R5`, `R6`) and the `$UsnJrnl` timeline showing `FILE_CREATE` followed by `BASIC_INFO_CHANGE`.
- Press **`Escape`** to close the drawer.
- Explain why `notes_copy.txt` (Explorer copy) and the 5 `archive_extract\asset_*.png` files are **Clean** (unlike raw `R1+R2` baselines which produced **6 false positives / 85.7% FPR** in our ablation study).
- Quickly click the **High** KPI card or type `helper` in Search to show server-side MongoDB filtering isolating `helper.dll`.

## 4. Honest Partial-Coverage Demo (3:00 – 3:45)

- Click **New Scan**.
- Drop **only** `sample_mft.csv` and click **Analyse File**.
- Point out the amber **Partial: `$MFT` only** banner explicitly noting that `R4/R5` and `R6` were skipped and that absence of alerts in a partial scan **cannot prove a file is clean**.

## 5. Offline Report & SHA-256 Verification (3:45 – 4:30)

- Reopen the 3-file scan from **History** (demonstrating MongoDB persistence).
- Click **HTML Report** and **SHA-256 Manifest** to download both files.
- Open the downloaded HTML report offline in a new browser tab.
- Verify integrity in PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 "$HOME\Downloads\ntfs-report-<jobId>.html"
Get-Content "$HOME\Downloads\ntfs-report-<jobId>.manifest.json"
```

- Show the SHA-256 hash matches `outputs["report.html"]` identically, confirming tamper evidence without blockchain.

## 6. Anticipated Q&A Points (4:30 – 5:00)

- **Why no blockchain?** Local SHA-256 baseline hashing + `manifest.json` provides fast, zero-cost integrity checking for single-node forensics. For external non-repudiation, Ed25519 signing + RFC 3161 timestamping is planned future scope.
- **How well does it scale?** On our synthetic benchmark (`tests/benchmark_engine.py`), **50,000 rows** process in **~25.5 s** using **~54 MB** peak RAM; for multi-GB `$MFT` images, the engine logs a `>=512 MiB` RSS warning and documents the `dissect.ntfs` + DuckDB upgrade path.
- **Can attackers bypass it?** Yes — kernel-level tools like `SetMACE` rewrite `$SI`, `$FN`, and journal metadata synchronously. Mitigating those requires an external baseline snapshot or pre-incident EDR telemetry.
- **Is the UI safe against malicious filenames?** Yes — `report.html` escapes HTML entities, `findings.csv` neutralizes Excel formulas (`=`, `+`, `-`, `@` prefixed with `'`), and React renders all strings as plain text nodes (verified by `tests/qa_edge_cases.py`).

