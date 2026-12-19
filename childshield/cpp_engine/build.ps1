$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BuildDir = Join-Path $ScriptDir "build"
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null

$SrcFiles = @(
    (Join-Path $ScriptDir "src\childshield_engine.cpp"),
    (Join-Path $ScriptDir "src\main.cpp")
)
$IncDir = Join-Path $ScriptDir "include"
$OutExe = Join-Path $BuildDir "childshield_engine.exe"

if (Get-Command g++ -ErrorAction SilentlyContinue) {
    Write-Host "Building CHILDSHIELD C++ engine with g++..."
    & g++ -std=c++17 -O2 -Wall -Wextra -I "$IncDir" $SrcFiles -o "$OutExe"
    Write-Host "Built: $OutExe"
} elseif (Get-Command clang++ -ErrorAction SilentlyContinue) {
    Write-Host "Building CHILDSHIELD C++ engine with clang++..."
    & clang++ -std=c++17 -O2 -Wall -Wextra -I "$IncDir" $SrcFiles -o "$OutExe"
    Write-Host "Built: $OutExe"
} elseif (Get-Command cmake -ErrorAction SilentlyContinue) {
    Write-Host "Building CHILDSHIELD C++ engine with CMake..."
    & cmake -S "$ScriptDir" -B "$BuildDir"
    & cmake --build "$BuildDir" --config Release
} else {
    Write-Warning "No C++ compiler (g++, clang++, or cmake) found on PATH."
    Write-Warning "Install MinGW-w64 (g++) or Visual Studio Build Tools, then re-run build.ps1."
    Write-Warning "CHILDSHIELD automatically uses its synchronized Python fallback engine until compiled."
    exit 0
}
