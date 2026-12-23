# Lab Dataset & Benchmark Scripts

Use these scripts inside an **isolated Windows VM** to produce labeled NTFS timestomp evaluation datasets and measure Precision, Recall, and F1 without touching real malware.

## 1. Generate labeled files

```powershell
powershell -ExecutionPolicy Bypass -File lab\generate_lab_dataset.ps1 -OutDir C:\Lab\NTFS_Case
```

## 2. Collect NTFS artifacts (elevated VM prompt)

Use Eric Zimmerman's `MFTECmd` or KAPE to export `$MFT` and `$UsnJrnl:$J` (raw or CSV), then scan them with `engine\run_scan.py` or upload them in the web app.

## 3. Benchmark accuracy

```powershell
python lab\evaluate_benchmark.py --results scan_out\results.json --ground-truth C:\Lab\NTFS_Case\ground_truth.csv --min-score 40
```

