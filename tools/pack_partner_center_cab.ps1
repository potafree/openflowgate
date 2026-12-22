# SPDX-License-Identifier: GPL-3.0-or-later
#
# Package ofg_wfp.sys + ofg_wfp.inf (+ ofg_wfp.pdb) into a Microsoft Partner
# Center attestation .cab.
#  - The packaged INF gets DriverVer = <today UTC>,<Version>.
#  - InfVerif is mandatory: the script fails if it is missing or reports errors.
# Production signing: sign the resulting .cab with an EV code signing
# certificate before uploading it to Partner Center -> Hardware -> Driver submissions.
param(
    [string]$OutDir = '',
    [string]$Version = '0.1.0.0',
    [string]$KitRoot = '',
    [string[]]$InfVerifArgs = @('/v', '/u')
)

$ErrorActionPreference = 'Stop'

if ($Version -notmatch '^\d{1,5}\.\d{1,5}\.\d{1,5}\.\d{1,5}$') {
    throw "Invalid -Version '$Version' (expected four numeric fields, e.g. 0.1.0.0)"
}
foreach ($part in $Version.Split('.')) {
    if ([int]$part -gt 65535) { throw "Invalid -Version '$Version' (each field must be <= 65535)" }
}

$Root = Split-Path -Parent $PSScriptRoot
$SysPath = Join-Path $Root 'build-driver-x64\ofg_wfp.sys'
$PdbPath = Join-Path $Root 'build-driver-x64\ofg_wfp.pdb'
$InfPath = Join-Path $Root 'drivers\windows\ofg_wfp\ofg_wfp.inf'

if (-not (Test-Path $SysPath)) {
    throw "ofg_wfp.sys not found at $SysPath. Run tools\build_wfp_sys.ps1 first."
}
if (-not (Test-Path $PdbPath)) {
    throw "ofg_wfp.pdb not found at $PdbPath. Run tools\build_wfp_sys.ps1 first."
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
Copy-Item $PdbPath (Join-Path $PkgDir 'ofg_wfp.pdb') -Force

# Stamp DriverVer in the packaged INF (the source INF is left untouched).
$PkgInf = Join-Path $PkgDir 'ofg_wfp.inf'
$DriverDate = (Get-Date).ToUniversalTime().ToString('MM/dd/yyyy', [System.Globalization.CultureInfo]::InvariantCulture)
$infText = [System.IO.File]::ReadAllText($InfPath)
$pattern = '(?m)^(DriverVer\s*=\s*).*$'
if ($infText -notmatch $pattern) { throw "DriverVer line not found in $InfPath" }
$infText = [regex]::Replace($infText, $pattern, ('${1}' + "$DriverDate,$Version"))
[System.IO.File]::WriteAllText($PkgInf, $infText, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "INF_DRIVERVER=$DriverDate,$Version"

# Locate infverif.exe (newest WDK Tools version first).
if (-not $KitRoot) {
    $KitRoot = if ($env:WDKContentRoot) { $env:WDKContentRoot.TrimEnd('\') } else { Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10' }
}
$InfVerif = Get-ChildItem -Path (Join-Path $KitRoot 'Tools\*\x64\infverif.exe'), (Join-Path $KitRoot 'bin\*\x64\infverif.exe') -ErrorAction SilentlyContinue |
    Sort-Object { try { [version]$_.Directory.Parent.Name } catch { [version]'0.0' } } -Descending |
    Select-Object -First 1
if (-not $InfVerif) {
    throw "infverif.exe not found under $KitRoot\Tools or $KitRoot\bin. Install the Windows Driver Kit; the INF must pass InfVerif before submission."
}
Write-Host "Running $($InfVerif.FullName) $($InfVerifArgs -join ' ') on ofg_wfp.inf..."
& $InfVerif.FullName @InfVerifArgs $PkgInf
if ($LASTEXITCODE -ne 0) { throw "InfVerif failed (exit code $LASTEXITCODE)" }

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
"$PkgDir\ofg_wfp.pdb"
"@
Set-Content -Path $DdfPath -Value $DdfContent -Encoding Ascii

makecab.exe /f $DdfPath | Out-Null
if ($LASTEXITCODE -ne 0) { throw "makecab.exe failed ($LASTEXITCODE)" }

$CabPath = Join-Path $OutDir $CabName
Write-Host "PARTNER_CENTER_CAB=$CabPath ($((Get-Item $CabPath).Length) bytes)"
Write-Host "Next step: sign $CabPath with your EV certificate (signtool sign /fd SHA256 /tr <RFC3161 timestamp URL> /td SHA256) and upload it to Microsoft Partner Center."
