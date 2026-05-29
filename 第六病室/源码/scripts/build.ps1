$ErrorActionPreference = "Stop"

$challengeRoot = Split-Path -Parent $PSScriptRoot
$repoRoot = Split-Path -Parent $challengeRoot
$distDir = Join-Path $challengeRoot "dist"
$objDir = Join-Path $challengeRoot "obj"
$binaryName = [string]::Concat(([char]0x7B2C), ([char]0x516D), ([char]0x75C5), ([char]0x5BA4), ".exe")
$binaryPath = Join-Path $distDir $binaryName
$resourceObject = Join-Path $objDir "records.res.o"

$pythonCommand = $null
if (Get-Command python -ErrorAction SilentlyContinue) {
    $pythonCommand = "python"
} else {
    $bundledPython = "C:\Users\hongke\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
    if (Test-Path $bundledPython) {
        $pythonCommand = $bundledPython
    }
}

if ($null -eq $pythonCommand) {
    throw "Required build tool not found on PATH: python"
}

foreach ($tool in @("windres", "g++")) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "Required build tool not found on PATH: $tool"
    }
}

New-Item -ItemType Directory -Force -Path $distDir | Out-Null
New-Item -ItemType Directory -Force -Path $objDir | Out-Null
Get-ChildItem -Path $distDir -Filter "*.exe" -File -ErrorAction SilentlyContinue | Remove-Item -Force

Push-Location $repoRoot
try {
    & $pythonCommand "challenge/scripts/generate_data.py"
    if ($LASTEXITCODE -ne 0) {
        throw "generate_data.py failed with exit code $LASTEXITCODE"
    }

    Push-Location $challengeRoot
    try {
        & windres -I include resources/records.rc $resourceObject
        if ($LASTEXITCODE -ne 0) {
            throw "windres failed with exit code $LASTEXITCODE"
        }

        & g++ -std=c++17 -Wall -Wextra -O2 -I include src/main.cpp src/crypto.cpp src/tls_callback.cpp src/veh.cpp $resourceObject -static-libgcc -static-libstdc++ -o $binaryPath
        if ($LASTEXITCODE -ne 0) {
            throw "g++ failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        Pop-Location
    }
}
finally {
    Pop-Location
}

if (-not (Test-Path $binaryPath)) {
    throw "Expected binary was not produced: $binaryPath"
}
