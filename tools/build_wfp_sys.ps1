# Host-clean unsigned x64 build & PE HVCI static gate for ofg_wfp.sys
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$DrvDir = Join-Path $Root 'drivers\windows\ofg_wfp'
$OutDir = Join-Path $Root 'build-driver-x64'
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Path $OutDir | Out-Null

$KitRoot = 'C:\Program Files (x86)\Windows Kits\10'
$IncVer = (Get-ChildItem "$KitRoot\Include" -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'km\fwpsk.h') } | Sort-Object Name -Descending | Select-Object -First 1).Name
if (-not $IncVer) { throw "WDK km\fwpsk.h not found under $KitRoot\Include" }
$KmdfVer = (Get-ChildItem "$KitRoot\Include\wdf\kmdf" -Directory | Sort-Object Name -Descending | Select-Object -First 1).Name
if (-not $KmdfVer) { throw "WDK KMDF headers not found under $KitRoot\Include\wdf\kmdf" }

Write-Host "WDK_VER=$IncVer KMDF_VER=$KmdfVer"

$vcvars = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat'
$incKm = "$KitRoot\Include\$IncVer\km"
$incShared = "$KitRoot\Include\$IncVer\shared"
$incKmdf = "$KitRoot\Include\wdf\kmdf\$KmdfVer"
$libKm = "$KitRoot\Lib\$IncVer\km\x64"
$libKmdf = "$KitRoot\Lib\wdf\kmdf\x64\$KmdfVer"

$srcList = @('driver.c', 'device.c', 'wfp_register.c', 'proc_tree.c', 'callout_tcp.c', 'watchdog.c')
$objs = @()

$batLines = @(
    '@echo off',
    "call `"$vcvars`" >nul",
    'if errorlevel 1 exit /b 1'
)

foreach ($s in $srcList) {
    $srcPath = Join-Path $DrvDir $s
    $objPath = Join-Path $OutDir ($s -replace '\.c$', '.obj')
    $objs += "`"$objPath`""
    $batLines += "cl.exe /nologo /c /kernel /std:c17 /W4 /WX /O2 /GS /guard:cf /Zp8 /D_KERNEL_MODE /D_AMD64_ /DAMD64 /D_WIN64 /DNDIS680=1 /DNTDDI_VERSION=0x0A00000C /D_WIN32_WINNT=0x0A00 /I`"$Root\include`" /I`"$DrvDir`" /I`"$incKm`" /I`"$incShared`" /I`"$incKmdf`" /Fo`"$objPath`" `"$srcPath`""
    $batLines += 'if errorlevel 1 exit /b 1'
}

$sysPath = Join-Path $OutDir 'ofg_wfp.sys'
$pdbPath = Join-Path $OutDir 'ofg_wfp.pdb'
$objArgs = $objs -join ' '
$batLines += "link.exe /nologo /DRIVER /KERNEL /SUBSYSTEM:NATIVE,10.00 /MACHINE:X64 /ENTRY:FxDriverEntry /INTEGRITYCHECK /GUARD:CF /OPT:REF /OPT:ICF /MERGE:_TEXT=.text /OUT:`"$sysPath`" /PDB:`"$pdbPath`" /LIBPATH:`"$libKm`" /LIBPATH:`"$libKmdf`" $objArgs WdfDriverEntry.lib WdfLdr.lib ntoskrnl.lib hal.lib fwpkclnt.lib netio.lib wdmsec.lib BufferOverflowFastFailK.lib uuid.lib"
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
Write-Host ("SYS_BUILD_SECONDS=" + [math]::Round($sw.Elapsed.TotalSeconds, 2))
Write-Host ("OFG_WFP_SYS_BYTES=" + $sysInfo.Length + " (" + [math]::Round($sysInfo.Length / 1KB, 1) + " KiB)")

# HVCI & NX-Pool PE Static Gate
$headers = Get-Content (Join-Path $OutDir 'headers.txt') -Raw
$imports = Get-Content (Join-Path $OutDir 'imports.txt') -Raw

if ($headers -notmatch 'Force integrity') { throw 'HVCI GATE FAIL: missing IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY (/INTEGRITYCHECK)' }
if ($headers -notmatch 'Guard') { throw 'HVCI GATE FAIL: missing /GUARD:CF' }

# Check zero RWX sections
$sections = $headers -split 'SECTION HEADER #'
foreach ($sec in $sections | Select-Object -Skip 1) {
    if (($sec -match 'Execute') -and ($sec -match 'Write')) {
        throw "HVCI GATE FAIL: RWX section detected!`n$sec"
    }
}

# Check zero forbidden non-NX pool APIs
if ($imports -match '\bExAllocatePool\b' -or $imports -match '\bExAllocatePoolWithTag\b') {
    throw 'HVCI GATE FAIL: forbidden non-NX ExAllocatePool/ExAllocatePoolWithTag import detected!'
}
if ($imports -notmatch '\bExAllocatePool2\b') {
    throw 'HVCI GATE FAIL: expected ExAllocatePool2 NX pool import!'
}

Write-Host 'HVCI_PE_GATE=PASS (FORCE_INTEGRITY=1, GUARD_CF=1, ZERO_RWX=1, NX_POOL_ONLY=1)'
