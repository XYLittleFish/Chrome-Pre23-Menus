<#
.SYNOPSIS
    Build Chrome Pre23 Menus wtsapi32.dll proxy with Visual Studio MSVC.
.DESCRIPTION
    Auto-discovers Visual Studio 2022/2019 x64 MSVC toolchain via vswhere.exe, builds
    build\wtsapi32.dll with static CRT (/MT), and optionally compiles and runs
    build\self_verify.exe when -Verify is specified.
    Never modifies Chrome's installation directory or any system directory.
#>
param(
    [switch]$Verify,
    [switch]$SkipChromeVerify,
    [string]$VcVarsPath = ""
)

$ErrorActionPreference = "Stop"

function Resolve-VcVars64 {
    param([string]$ExplicitPath)
    if ($ExplicitPath -and (Test-Path $ExplicitPath)) { return $ExplicitPath }

    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $installPath = & $vswhere -latest -products * `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
            -property installationPath 2>$null
        if ($installPath) {
            $cand = Join-Path $installPath "VC\Auxiliary\Build\vcvars64.bat"
            if (Test-Path $cand) { return $cand }
        }
    }

    $fallbacks = @(
        "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
    )
    foreach ($f in $fallbacks) {
        if (Test-Path $f) { return $f }
    }
    throw "Visual Studio x64 C++ Build Tools (vcvars64.bat) not found."
}

$vcvars = Resolve-VcVars64 -ExplicitPath $VcVarsPath
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$outDir = Join-Path $root "build"
$objDir = Join-Path $outDir "obj"
New-Item -ItemType Directory -Force -Path $objDir | Out-Null

$asmSrc = Join-Path $root "src\wtsapi32_thunks.asm"
$proxySrc = Join-Path $root "src\wtsapi32_proxy.cpp"
$patchSrc = Join-Path $root "src\pre23_menus_patch.cpp"
$defFile = Join-Path $root "wtsapi32.def"
$outDll = Join-Path $outDir "wtsapi32.dll"
$iniSrc = Join-Path $root "chrome_pre23_menus.ini"
$iniDst = Join-Path $outDir "chrome_pre23_menus.ini"

Write-Host "[1/3] Toolchain: $vcvars"
Write-Host "[2/3] Building build\wtsapi32.dll (MSVC x64 /MT /W4) ..."

$buildCmd = @(
    "call `"$vcvars`" >nul"
    "ml64 /nologo /c /Fo`"$objDir\wtsapi32_thunks.obj`" `"$asmSrc`""
    "cl /nologo /c /std:c++20 /utf-8 /O2 /W4 /MT /EHsc /GR- /DUNICODE /D_UNICODE /DNOMINMAX /D_WIN32_WINNT=0x0601 /D_CRT_SECURE_NO_WARNINGS /Fo`"$objDir\wtsapi32_proxy.obj`" `"$proxySrc`""
    "cl /nologo /c /std:c++20 /utf-8 /O2 /W4 /MT /EHsc /GR- /DUNICODE /D_UNICODE /DNOMINMAX /D_WIN32_WINNT=0x0601 /D_CRT_SECURE_NO_WARNINGS /Fo`"$objDir\pre23_menus_patch.obj`" `"$patchSrc`""
    "link /nologo /DLL /OPT:REF /OPT:ICF /DEF:`"$defFile`" /OUT:`"$outDll`" /IMPLIB:`"$objDir\wtsapi32.lib`" `"$objDir\wtsapi32_thunks.obj`" `"$objDir\wtsapi32_proxy.obj`" `"$objDir\pre23_menus_patch.obj`" kernel32.lib"
) -join " && "

cmd /c $buildCmd
if ($LASTEXITCODE -ne 0) {
    throw "MSVC build failed with exit code $LASTEXITCODE"
}

if (Test-Path $iniSrc) {
    Copy-Item -Force $iniSrc $iniDst
}

$fi = Get-Item $outDll
Write-Host ("[3/3] Built: {0} ({1:N0} bytes)" -f $fi.FullName, $fi.Length)

if ($Verify) {
    $verifySrc = Join-Path $root "tests\self_verify.cpp"
    $verifyExe = Join-Path $outDir "self_verify.exe"
    Write-Host ""
    Write-Host "[Verify] Building & running self_verify.exe ..."
    $verifyCmd = @(
        "call `"$vcvars`" >nul"
        "cl /nologo /std:c++20 /utf-8 /O2 /W4 /MT /EHsc /GR- /DUNICODE /D_UNICODE /DNOMINMAX /D_WIN32_WINNT=0x0601 /D_CRT_SECURE_NO_WARNINGS `"$verifySrc`" /Fe:`"$verifyExe`" /Fo:`"$objDir\self_verify.obj`" /link advapi32.lib"
    ) -join " && "
    cmd /c $verifyCmd
    if ($LASTEXITCODE -ne 0) {
        throw "self_verify.cpp build failed with exit code $LASTEXITCODE"
    }
    $verifyArgs = @($outDll)
    if ($SkipChromeVerify) { $verifyArgs += "--skip-chrome" }
    & $verifyExe @verifyArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Self-verification failed with exit code $LASTEXITCODE"
    }
}
