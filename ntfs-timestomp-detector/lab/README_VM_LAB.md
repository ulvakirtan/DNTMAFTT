# Isolated Windows VM Lab Guide (MITRE ATT&CK T1070.006)

This guide covers collecting **real NTFS artifacts** (`$MFT`, `$UsnJrnl:$J`, `$LogFile`) inside a disposable Windows virtual machine so evaluation uses genuine filesystem metadata rather than only synthetic CSVs.

> **Safety Warning:** Run all generator and timestomp simulation scripts strictly inside an isolated VM (VMware Workstation or VirtualBox) inside `C:\LabTest\`. Never run them on a host OS or production endpoint.

## 1. Snapshot Workflow (VMware Workstation / VirtualBox)

1. Provision a clean Windows 10/11 evaluation VM with NTFS on `C:\`.
2. Disconnect or isolate the VM network adapter (Host-Only or Disabled) before testing.
3. Install read-only forensic acquisition tools inside the VM (or mount them via read-only ISO/shared folder):
   - **MFTECmd** (Eric Zimmerman Tools)
   - **KAPE** (optional automated collector)
   - **FTK Imager** (optional GUI read-only exporter)
   - **LogFileParser** (optional, required only for `$LogFile` CSV event correlation — rule `R6`)
   - **Python 3.10+**
4. Take a baseline VM snapshot named **`clean-ntfs-baseline`**.
5. Run one experiment per run, export artifacts to an off-VM folder (or read-only share), then **revert to `clean-ntfs-baseline`** between runs so `$UsnJrnl` and `$MFT` stay uncontaminated by prior trials.

## 2. Generate Labelled Lab Files Inside `C:\LabTest\`

From an **elevated** PowerShell prompt inside the VM:

```powershell
# Benign workload (normal create, copy, move, 10-file ZIP + Expand-Archive, logs/downloads)
powershell -ExecutionPolicy Bypass -File lab\generate_benign.ps1 -LabDir C:\LabTest

# Simulated $SI timestomp workload (uses kernel32.SetFileTime on dummy files ONLY)
python lab\generate_timestomp_lab.py --lab-dir C:\LabTest
```

Both scripts append rows to `C:\LabTest\ground_truth.csv` with exact UTC ISO timestamps and scenario labels (`benign_*` or `attack_*`).

## 3. Read-Only Evidence Collection (No Timestamp Modification)

Wait ~10 seconds after the lab scripts finish so NTFS flushes metadata, then collect artifacts **read-only** from an elevated prompt:

### Option A — Raw Extraction (FTK Imager)
1. Open **FTK Imager** → *File → Add Evidence Item → Logical Drive → `C:\`*.
2. Expand `[root]` and right-click → *Export Files…* to an external output directory (e.g., `D:\Evidence\`):
   - `$MFT`
   - `$LogFile`
   - `$Extend\$UsnJrnl:$J` (save as `$UsnJrnl_J.bin` or `$J`)

### Option B — KAPE Target Collection
```powershell
kape.exe --tsource C: --tdest D:\Evidence\raw --target !SANS_Triage
```

### Option C — Convert to CSV with MFTECmd / LogFileParser (Recommended for Full R1–R7)
```powershell
# Parse $MFT -> CSV
MFTECmd.exe -f D:\Evidence\$MFT --csv D:\Evidence\csv --csvf mft.csv

# Parse $UsnJrnl:$J -> CSV (pass $MFT for parent path resolution)
MFTECmd.exe -f D:\Evidence\$J -m D:\Evidence\$MFT --csv D:\Evidence\csv --csvf usn.csv

# Optional: parse $LogFile -> CSV events (enables rule R6)
LogFileParser.exe /LogFileFile:D:\Evidence\$LogFile /OutputPath:D:\Evidence\csv
```

> **Tip:** Avoid writing output files directly into `C:\LabTest\`, and prefer exporting to a secondary volume (`D:\`) or VM share so the capture itself does not pollute the test folder.

## 4. Run Ablation Evaluation

```powershell
python lab\evaluate.py `
  --mft D:\Evidence\csv\mft.csv `
  --usn D:\Evidence\csv\usn.csv `
  --ground-truth C:\LabTest\ground_truth.csv `
  --out-dir lab\eval_out
```

Add `--logfile D:\Evidence\csv\logfile_events.csv` when converted `$LogFile` redo/undo events are available, and `--threshold-sweep` to evaluate score cutoffs from `20` to `70`.

## 5. Known Forensic Limitation (Kernel-Level Timestomping)

Standard user-mode APIs (`SetFileTime` / `NtSetInformationFile`) modify only `$STANDARD_INFORMATION` (`0x10`) while leaving `$FILE_NAME` (`0x30`), `$UsnJrnl:$J`, and `$LogFile` intact — which this engine reliably detects.

However, **kernel-level timestomping tools** (for example, `SetMACE` or direct raw-volume writes via a kernel driver) can overwrite `$SI`, `$FN`, and journal metadata synchronously. If all internal NTFS artifacts are rewritten consistently at the kernel layer, single-host post-mortem correlation alone **cannot** prove tampering; detection requires an **external baseline snapshot**, EDR telemetry collected prior to tampering, or an off-host cryptographic anchor.

