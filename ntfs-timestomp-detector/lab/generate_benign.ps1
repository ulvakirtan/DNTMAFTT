<#
.SYNOPSIS
  Generates benign NTFS file-activity workloads strictly inside C:\LabTest\
  inside an isolated Windows VM and appends labels to ground_truth.csv.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File lab\generate_benign.ps1 -LabDir C:\LabTest
#>
param(
  [string]$LabDir = "C:\LabTest",
  [switch]$ConfirmLab
)

$ErrorActionPreference = "Stop"

# Strict safety guard: refuse to touch anything outside a LabTest directory unless confirmed
$LeafName = Split-Path -Path $LabDir -Leaf
if ($LeafName -ne "LabTest" -and -not $ConfirmLab) {
  throw "Safety guard: -LabDir must end in 'LabTest' (got '$LabDir'), or pass -ConfirmLab explicitly."
}

$NormLab = [System.IO.Path]::GetFullPath($LabDir)
$Forbidden = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, "C:\Windows", "C:\Users")
foreach ($bad in $Forbidden) {
  if ($bad -and $NormLab.TrimEnd('\').ToLowerInvariant() -eq $bad.TrimEnd('\').ToLowerInvariant()) {
    throw "Safety guard: refusing to run directly inside system folder '$NormLab'."
  }
}

$CreateDir = Join-Path $NormLab "benign_create"
$CopyDir   = Join-Path $NormLab "benign_copy"
$MoveSrc   = Join-Path $NormLab "benign_move_src"
$MoveDst   = Join-Path $NormLab "benign_move_dst"
$ZipSrc    = Join-Path $NormLab "benign_zip_src"
$ZipDst    = Join-Path $NormLab "benign_zip_extract"
$LogsDir   = Join-Path $NormLab "benign_logs"
$DownDir   = Join-Path $NormLab "benign_downloads"

New-Item -ItemType Directory -Force -Path $CreateDir, $CopyDir, $MoveSrc, $MoveDst, $ZipSrc, $ZipDst, $LogsDir, $DownDir | Out-Null

$TruthPath = Join-Path $NormLab "ground_truth.csv"
if (-not (Test-Path $TruthPath)) {
  "file_path,file_name,label,category,recorded_utc" | Set-Content -Path $TruthPath -Encoding UTF8
}

function Add-TruthRow([string]$FilePath, [string]$Category) {
  $name = [System.IO.Path]::GetFileName($FilePath)
  $utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ")
  $line = '"{0}","{1}","clean","{2}","{3}"' -f ($FilePath -replace '"', '""'), ($name -replace '"', '""'), $Category, $utc
  Add-Content -Path $TruthPath -Value $line -Encoding UTF8
}

# 1. Normal newly created files
for ($i = 1; $i -le 6; $i++) {
  $p = Join-Path $CreateDir "normal_doc_$i.txt"
  Set-Content -Path $p -Value "Benign newly created document #$i" -Encoding UTF8
  Add-TruthRow $p "benign_create"
}

# 2. Explorer-style copy (preserves source LastWriteTimeUtc while updating CreatedUtc on copy)
$OldModified = [datetime]::SpecifyKind([datetime]"2025-03-10T09:15:22.1234567", [System.DateTimeKind]::Utc)
for ($i = 1; $i -le 4; $i++) {
  $src = Join-Path $CreateDir "copy_source_$i.txt"
  Set-Content -Path $src -Value "Benign source file for Explorer-style copy #$i" -Encoding UTF8
  (Get-Item $src).LastWriteTimeUtc = $OldModified
  Add-TruthRow $src "benign_create"

  Start-Sleep -Milliseconds 150
  $dst = Join-Path $CopyDir "copied_doc_$i.txt"
  Copy-Item -Path $src -Destination $dst -Force
  # Explorer preserves LastWriteTimeUtc on copy
  (Get-Item $dst).LastWriteTimeUtc = $OldModified
  Add-TruthRow $dst "benign_copy"
}

# 3. Cross-folder move within same NTFS volume
for ($i = 1; $i -le 4; $i++) {
  $src = Join-Path $MoveSrc "moved_item_$i.txt"
  Set-Content -Path $src -Value "Benign file to be moved across folders #$i" -Encoding UTF8
  Start-Sleep -Milliseconds 100
  $dst = Join-Path $MoveDst "moved_item_$i.txt"
  Move-Item -Path $src -Destination $dst -Force
  Add-TruthRow $dst "benign_move"
}

# 4. Create 10-file ZIP archive and extract via Expand-Archive (even 2-sec DOS timestamps)
$ZipBase = [datetime]::SpecifyKind([datetime]"2024-08-20T14:30:00", [System.DateTimeKind]::Utc)
for ($i = 1; $i -le 10; $i++) {
  $zp = Join-Path $ZipSrc ("archive_asset_{0:D2}.dat" -f $i)
  Set-Content -Path $zp -Value "Benign archive payload #$i" -Encoding UTF8
  (Get-Item $zp).LastWriteTimeUtc = $ZipBase.AddSeconds($i * 2)
}
$ZipFile = Join-Path $NormLab "benign_bundle.zip"
Compress-Archive -Path (Join-Path $ZipSrc "*") -DestinationPath $ZipFile -Force
Start-Sleep -Milliseconds 200
Expand-Archive -Path $ZipFile -DestinationPath $ZipDst -Force
Get-ChildItem -Path $ZipDst -File | ForEach-Object {
  Add-TruthRow $_.FullName "benign_zip_extract"
}

# 5. Simulated logs and downloads
for ($i = 1; $i -le 3; $i++) {
  $logPath = Join-Path $LogsDir "app_service_$i.log"
  Set-Content -Path $logPath -Value "$(Get-Date -Format o) INFO benign heartbeat $i" -Encoding UTF8
  Add-Content -Path $logPath -Value "$(Get-Date -Format o) INFO benign flush complete" -Encoding UTF8
  Add-TruthRow $logPath "benign_create"

  $dlPath = Join-Path $DownDir "manual_sample_$i.pdf"
  Set-Content -Path $dlPath -Value "%PDF-1.4 benign placeholder #$i" -Encoding ASCII
  Add-TruthRow $dlPath "benign_create"
}

Write-Host "Benign lab workload generated under: $NormLab"
Write-Host "Ground truth updated:                $TruthPath"

