<#
.SYNOPSIS
  Creates a controlled forensic test dataset inside an isolated Windows VM folder.
  Generates benign files (normal create, edit, copy, ZIP-style 2-sec DOS timestamps)
  and simulated timestomped files (backdated CreationTime / LastWriteTime with zeroed sub-seconds),
  plus a ground_truth.csv manifest for evaluate_benchmark.py.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File lab\generate_lab_dataset.ps1 -OutDir C:\Lab\NTFS_Case
#>
param(
  [string]$OutDir = ".\lab_dataset"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$BenignDir = Join-Path $OutDir "benign"
$StompDir = Join-Path $OutDir "timestomped"
$ArchiveDir = Join-Path $OutDir "unzipped_archive"
New-Item -ItemType Directory -Force -Path $BenignDir, $StompDir, $ArchiveDir | Out-Null

$TruthRows = @()

# 1. Normal newly created files (expect Clean)
for ($i = 1; $i -le 5; $i++) {
  $p = Join-Path $BenignDir "normal_$i.txt"
  Set-Content -Path $p -Value "Benign control document $i created at $(Get-Date -Format o)"
  $TruthRows += [PSCustomObject]@{ FileName = "normal_$i.txt"; RelativePath = "benign\normal_$i.txt"; Label = "clean"; Scenario = "normal_create" }
}

# 2. Simulated archive extraction (even 2-second DOS timestamps, expect Clean/Low)
$DosTime = [datetime]::SpecifyKind([datetime]"2024-06-15 10:20:30", [System.DateTimeKind]::Utc)
for ($i = 1; $i -le 4; $i++) {
  $p = Join-Path $ArchiveDir "asset_$i.dat"
  Set-Content -Path $p -Value "Extracted archive payload $i"
  (Get-Item $p).LastWriteTimeUtc = $DosTime
  $TruthRows += [PSCustomObject]@{ FileName = "asset_$i.dat"; RelativePath = "unzipped_archive\asset_$i.dat"; Label = "clean"; Scenario = "archive_extract" }
}

# 3. Simulated timestomped files (backdated $SI Created & Modified with zeroed sub-seconds)
$StompTargets = @(
  @{ Name = "fake_update.bin"; Created = "2019-01-01 00:00:00"; Modified = "2019-01-01 00:00:00" },
  @{ Name = "helper_sim.dat";  Created = "2021-03-14 08:15:30"; Modified = "2021-03-14 08:15:30" },
  @{ Name = "beacon_sim.log";  Created = "2020-07-04 12:00:00"; Modified = "2020-07-04 12:00:00" },
  @{ Name = "loader_sim.txt";  Created = "2022-11-01 09:30:00"; Modified = "2026-01-01 09:30:00" }
)

foreach ($t in $StompTargets) {
  $p = Join-Path $StompDir $t.Name
  Set-Content -Path $p -Value "Harmless lab marker for MITRE T1070.006 evaluation: $($t.Name)"
  $item = Get-Item $p
  $item.CreationTimeUtc = [datetime]::SpecifyKind([datetime]$t.Created, [System.DateTimeKind]::Utc)
  $item.LastWriteTimeUtc = [datetime]::SpecifyKind([datetime]$t.Modified, [System.DateTimeKind]::Utc)
  $TruthRows += [PSCustomObject]@{ FileName = $t.Name; RelativePath = "timestomped\$($t.Name)"; Label = "timestomped"; Scenario = "backdated_si_zero_subsec" }
}

$TruthPath = Join-Path $OutDir "ground_truth.csv"
$TruthRows | Export-Csv -Path $TruthPath -NoTypeInformation -Encoding UTF8

Write-Host "Lab dataset created under: $OutDir"
Write-Host "Ground truth written to:   $TruthPath"
Write-Host "Next step (elevated VM): extract `$MFT and `$UsnJrnl:`$J with KAPE or MFTECmd, then run:"
Write-Host "  python lab\evaluate_benchmark.py --results <results.json> --ground-truth $TruthPath"

