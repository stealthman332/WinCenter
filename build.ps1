param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release",
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

$vsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$msbuild = $null

if (Test-Path $vsWhere) {
    $vsPath = & $vsWhere -latest -products * -property installationPath
    if ($vsPath) {
        $candidate = Join-Path $vsPath "MSBuild\Current\Bin\MSBuild.exe"
        if (Test-Path $candidate) {
            $msbuild = $candidate
        }
    }
}

if (-not $msbuild) {
    $cmd = Get-Command msbuild -ErrorAction SilentlyContinue
    if ($cmd) {
        $msbuild = $cmd.Source
    }
}

if (-not $msbuild) {
    throw "Could not locate MSBuild.exe. Install Visual Studio 2022 or Build Tools."
}

Write-Host "Using MSBuild: $msbuild"
& $msbuild (Join-Path $repoRoot "WinCenter.sln") /m /t:Build /p:Configuration=$Configuration /v:minimal
if ($LASTEXITCODE -ne 0) {
    throw "MSBuild failed with exit code $LASTEXITCODE"
}

$distDir = Join-Path $repoRoot "dist"
New-Item -ItemType Directory -Path $distDir -Force | Out-Null

$builtExe = Join-Path $repoRoot "src\WinCenter.App\bin\$Configuration\WinCenter.exe"
$distExe = Join-Path $distDir "WinCenter.exe"
Copy-Item -Path $builtExe -Destination $distExe -Force

$sizeBytes = (Get-Item $distExe).Length
Write-Host ("Built single-file executable: {0} ({1:N0} bytes / {2:F2} KB)" -f $distExe, $sizeBytes, ($sizeBytes / 1024.0))

if (-not $SkipTests) {
    $testExe = Join-Path $repoRoot "tests\WinCenter.Tests\bin\$Configuration\WinCenter.Tests.exe"
    Write-Host "Running tests: $testExe"
    & $testExe
    if ($LASTEXITCODE -ne 0) {
        throw "Unit tests failed with exit code $LASTEXITCODE"
    }
}
