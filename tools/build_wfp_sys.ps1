# SPDX-License-Identifier: GPL-3.0-or-later
#
# Unsigned x64 build of ofg_wfp.sys (with PDB) plus a static PE/HVCI gate.
# Requirements: Visual Studio 2022 (any edition, incl. Build Tools) with the
# MSVC x64 toolset, and the Windows Driver Kit (KMDF 1.31 headers/libs).
# Minimum target OS: Windows 10 2004 (KMDF 1.31, ExAllocatePool2).
param(
    [string]$KitRoot = ''
)
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$DrvDir = Join-Path $Root 'drivers\windows\ofg_wfp'
$OutDir = Join-Path $Root 'build-driver-x64'
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Path $OutDir | Out-Null

if (-not $KitRoot) {
    $KitRoot = if ($env:WDKContentRoot) { $env:WDKContentRoot.TrimEnd('\') } else { Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10' }
}
if (-not (Test-Path $KitRoot)) { throw "Windows Kits root not found: $KitRoot" }
$IncVer = (Get-ChildItem "$KitRoot\Include" -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'km\fwpsk.h') } | Sort-Object Name -Descending | Select-Object -First 1).Name
if (-not $IncVer) { throw "WDK km\fwpsk.h not found under $KitRoot\Include" }
# Build against KMDF 1.31 and require 1.31 at load time (Windows 10 2004+).
$KmdfVer = '1.31'
if (-not (Test-Path "$KitRoot\Include\wdf\kmdf\$KmdfVer")) { throw "KMDF $KmdfVer headers not found under $KitRoot\Include\wdf\kmdf" }
if (-not (Test-Path "$KitRoot\Lib\wdf\kmdf\x64\$KmdfVer")) { throw "KMDF $KmdfVer libraries not found under $KitRoot\Lib\wdf\kmdf\x64" }

Write-Host "WDK_VER=$IncVer KMDF_VER=$KmdfVer"

# Locate Visual Studio dynamically (Community/Professional/Enterprise/BuildTools, hosted runners).
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw "vswhere.exe not found at $vswhere (install Visual Studio 2022 or Build Tools)" }
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
if (-not $vsPath) { throw 'No Visual Studio installation with the MSVC x64 toolset was found by vswhere.exe' }
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found at $vcvars" }
Write-Host "VS_PATH=$vsPath"
$incKm = "$KitRoot\Include\$IncVer\km"
$incShared = "$KitRoot\Include\$IncVer\shared"
$incKmdf = "$KitRoot\Include\wdf\kmdf\$KmdfVer"
$libKm = "$KitRoot\Lib\$IncVer\km\x64"
$libKmdf = "$KitRoot\Lib\wdf\kmdf\x64\$KmdfVer"

$compilerPdb = Join-Path $OutDir 'ofg_wfp_cl.pdb'
$srcList = @('driver.c', 'device.c', 'wfp_register.c', 'proc_tree.c', 'callout_tcp.c', 'callout_udp.c', 'watchdog.c')
$objs = @()

$batLines = @(
    '@echo off',
    "call `"$vcvars`" >nul",
    'if errorlevel 1 exit /b 1'
)

# NTDDI_VERSION 0x0A000008 = NTDDI_WIN10_VB (2004), so no API newer than the OS floor can be used.
foreach ($s in $srcList) {
    $srcPath = Join-Path $DrvDir $s
    $objPath = Join-Path $OutDir ($s -replace '\.c$', '.obj')
    $objs += "`"$objPath`""
    $batLines += "cl.exe /nologo /c /kernel /std:c17 /W4 /WX /external:W0 /O2 /Zi /Fd`"$compilerPdb`" /GS /guard:cf /Zp8 /D_AMD64_ /DAMD64 /D_WIN64 /DNDIS680=1 /DNTDDI_VERSION=0x0A000008 /D_WIN32_WINNT=0x0A00 /DKMDF_VERSION_MAJOR=1 /DKMDF_VERSION_MINOR=31 /DKMDF_MINIMUM_VERSION_REQUIRED=31 /I`"$Root\include`" /I`"$DrvDir`" /external:I`"$incKm`" /external:I`"$incShared`" /external:I`"$incKmdf`" /Fo`"$objPath`" `"$srcPath`""
    $batLines += 'if errorlevel 1 exit /b 1'
}

$sysPath = Join-Path $OutDir 'ofg_wfp.sys'
$pdbPath = Join-Path $OutDir 'ofg_wfp.pdb'
$objArgs = $objs -join ' '
$batLines += "link.exe /nologo /DRIVER /KERNEL /SUBSYSTEM:NATIVE,10.00 /MACHINE:X64 /ENTRY:FxDriverEntry /INTEGRITYCHECK /GUARD:CF /OPT:REF /OPT:ICF /MERGE:_TEXT=.text /DEBUG /DEBUGTYPE:CV /OUT:`"$sysPath`" /PDB:`"$pdbPath`" /LIBPATH:`"$libKm`" /LIBPATH:`"$libKmdf`" $objArgs WdfDriverEntry.lib WdfLdr.lib ntoskrnl.lib hal.lib fwpkclnt.lib netio.lib ndis.lib wdmsec.lib BufferOverflowFastFailK.lib uuid.lib"
$batLines += 'if errorlevel 1 exit /b 1'
$batLines += "dumpbin /headers `"$sysPath`" > `"$OutDir\headers.txt`""
$batLines += "dumpbin /imports `"$sysPath`" > `"$OutDir\imports.txt`""

$batPath = Join-Path $OutDir '_build_sys.bat'
Set-Content -Path $batPath -Value ($batLines -join "`r`n") -Encoding Ascii
$sw = [System.Diagnostics.Stopwatch]::StartNew()
cmd /c "`"$batPath`""
$rc = $LASTEXITCODE
$sw.Stop()
if ($rc -ne 0) { throw "ofg_wfp.sys build failed ($rc)" }

$sysInfo = Get-Item $sysPath
if (-not (Test-Path $pdbPath)) { throw "Linker did not produce $pdbPath" }
Write-Host ("OFG_WFP_PDB=" + $pdbPath + " (" + (Get-Item $pdbPath).Length + " bytes)")
Write-Host ("SYS_BUILD_SECONDS=" + [math]::Round($sw.Elapsed.TotalSeconds, 2))
Write-Host ("OFG_WFP_SYS_BYTES=" + $sysInfo.Length + " (" + [math]::Round($sysInfo.Length / 1KB, 1) + " KiB)")

# Locale-independent binary PE HVCI & NX-Pool Static Gate
$peBytes = [System.IO.File]::ReadAllBytes($sysPath)
$peOff = [BitConverter]::ToInt32($peBytes, 0x3C)
if ([BitConverter]::ToUInt32($peBytes, $peOff) -ne 0x00004550) { throw 'Invalid PE signature' }
$numSections = [BitConverter]::ToUInt16($peBytes, $peOff + 6)
$optSize = [BitConverter]::ToUInt16($peBytes, $peOff + 20)
$optOff = $peOff + 24
$optMagic = [BitConverter]::ToUInt16($peBytes, $optOff)
if ($optMagic -ne 0x020B) { throw "Expected PE32+ (0x020B), got 0x$($optMagic.ToString('X'))" }

$dllChars = [BitConverter]::ToUInt16($peBytes, $optOff + 70)
$hasForceIntegrity = (($dllChars -band 0x0080) -ne 0)
$hasGuardCf = (($dllChars -band 0x4000) -ne 0)
$hasNxCompat = (($dllChars -band 0x0100) -ne 0)

if (-not $hasForceIntegrity) { throw "HVCI GATE FAIL: IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY (0x0080) not set (DllCharacteristics=0x$($dllChars.ToString('X4')))" }
if (-not $hasGuardCf) { throw "HVCI GATE FAIL: IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000) not set (DllCharacteristics=0x$($dllChars.ToString('X4')))" }

$secOff = $optOff + $optSize
for ($i = 0; $i -lt $numSections; $i++) {
    $off = $secOff + ($i * 40)
    $secName = [System.Text.Encoding]::ASCII.GetString($peBytes, $off, 8).Trim([char]0)
    $secChars = [BitConverter]::ToUInt32($peBytes, $off + 36)
    $isExec = (($secChars -band 0x20000000) -ne 0)
    $isWrite = (($secChars -band 0x80000000) -ne 0)
    if ($isExec -and $isWrite) {
        throw "HVCI GATE FAIL: RWX section detected: $secName (0x$($secChars.ToString('X8')))"
    }
}

$imports = Get-Content (Join-Path $OutDir 'imports.txt') -Raw
if ($imports -match '\bExAllocatePool\b' -or $imports -match '\bExAllocatePoolWithTag\b') {
    throw 'HVCI GATE FAIL: forbidden non-NX ExAllocatePool/ExAllocatePoolWithTag import detected!'
}
if ($imports -notmatch '\bExAllocatePool2\b') {
    throw 'HVCI GATE FAIL: expected ExAllocatePool2 NX pool import!'
}

Write-Host ("HVCI_PE_GATE=PASS (DllCharacteristics=0x" + $dllChars.ToString('X4') + ", FORCE_INTEGRITY=1, GUARD_CF=1, NX_COMPAT=" + [int]$hasNxCompat + ", SECTIONS=" + $numSections + ", ZERO_RWX=1, NX_POOL_ONLY=1)")
