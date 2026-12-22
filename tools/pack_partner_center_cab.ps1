# Package ofg_wfp.sys + ofg_wfp.inf into a Microsoft Partner Center Attestation .cab
# Note: Production signing requires signing the resulting .cab with an EV code signing
# certificate before uploading to Microsoft Partner Center -> Hardware -> Driver submissions.
param(
    [string]$OutDir = '',
    [string]$Version = '0.1.0.0'
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$SysPath = Join-Path $Root 'build-driver-x64\ofg_wfp.sys'
$PdbPath = Join-Path $Root 'build-driver-x64\ofg_wfp.pdb'
$InfPath = Join-Path $Root 'drivers\windows\ofg_wfp\ofg_wfp.inf'

if (-not (Test-Path $SysPath)) {
    throw "ofg_wfp.sys not found at $SysPath. Run tools\build_wfp_sys.ps1 first."
}
if (-not (Test-Path $InfPath)) {
    throw "ofg_wfp.inf not found at $InfPath."
}

if (-not $OutDir) {
    $OutDir = Join-Path $Root 'build-partner-center'
}
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
$PkgDir = Join-Path $OutDir 'pkg'
New-Item -ItemType Directory -Path $PkgDir -Force | Out-Null

Copy-Item $SysPath (Join-Path $PkgDir 'ofg_wfp.sys') -Force
Copy-Item $InfPath (Join-Path $PkgDir 'ofg_wfp.inf') -Force
if (Test-Path $PdbPath) {
    Copy-Item $PdbPath (Join-Path $PkgDir 'ofg_wfp.pdb') -Force
}

$KitBin = (Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64' -Directory | Sort-Object FullName -Descending | Select-Object -First 1).FullName
$InfVerif = Join-Path (Split-Path -Parent (Split-Path -Parent $KitBin)) 'Tools\10.0.26100.0\x64\infverif.exe'
if (-not (Test-Path $InfVerif)) {
    $InfVerif = (Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Tools\*\x64\infverif.exe' -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1).FullName
}
if ($InfVerif -and (Test-Path $InfVerif)) {
    Write-Host "Running InfVerif /v /u on ofg_wfp.inf..."
    & $InfVerif /v /u (Join-Path $PkgDir 'ofg_wfp.inf')
    if ($LASTEXITCODE -ne 0) { throw "InfVerif failed ($LASTEXITCODE)" }
} else {
    Write-Host "WARNING: infverif.exe not found in WDK; skipping INF static check."
}

$DdfPath = Join-Path $OutDir 'ofg_wfp.ddf'
$CabName = "OpenFlowGate-wfp-x64-$Version.cab"
$DdfContent = @"
.OPTION EXPLICIT
.Set CabinetFileCountThreshold=0
.Set FolderFileCountThreshold=0
.Set FolderSizeThreshold=0
.Set MaxCabinetSize=0
.Set MaxDiskFileCount=0
.Set MaxDiskSize=0
.Set CompressionType=MSZIP
.Set Cabinet=on
.Set Compress=on
.Set CabinetNameTemplate=$CabName
.Set DiskDirectoryTemplate=$OutDir
.Set DestinationDir=ofg_wfp_x64
"$PkgDir\ofg_wfp.sys"
"$PkgDir\ofg_wfp.inf"
"@
if (Test-Path (Join-Path $PkgDir 'ofg_wfp.pdb')) {
    $DdfContent += "`r`n`"$PkgDir\ofg_wfp.pdb`""
}
Set-Content -Path $DdfPath -Value $DdfContent -Encoding Ascii

makecab.exe /f $DdfPath | Out-Null
if ($LASTEXITCODE -ne 0) { throw "makecab.exe failed ($LASTEXITCODE)" }

$CabPath = Join-Path $OutDir $CabName
Write-Host "PARTNER_CENTER_CAB=$CabPath ($((Get-Item $CabPath).Length) bytes)"
Write-Host "Next step: sign $CabPath with your EV certificate (signtool /fd SHA256 /tr http://timestamp.digicert.com /td SHA256) and upload to Microsoft Partner Center."
