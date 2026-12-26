#!/usr/bin/env pwsh
<#
.SYNOPSIS
Bootstrap: embedded Python -> venv -> dependencies -> automated tests.

.PARAMETER Force
Reinstall the embedded Python even if it is already up to date.

.PARAMETER PytestArgs
Extra arguments passed to pytest.

.NOTES
Environment overrides: PYTHON_VERSION, PBS_RELEASE (python-build-standalone tag).
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [Parameter(ValueFromRemainingArguments)][string[]]$PytestArgs = @()
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$PythonVersion = if ($env:PYTHON_VERSION) { $env:PYTHON_VERSION } else { '3.13.18' }
$Release = if ($env:PBS_RELEASE) { $env:PBS_RELEASE } else { '20261215' }

$root = Split-Path -Parent $PSScriptRoot
$pythonDir = Join-Path $root '.python'
$venvDir = Join-Path $root '.venv'
$stampFile = Join-Path $pythonDir '.stamp'
$stamp = "$PythonVersion+$Release"

function Write-Step([string]$Message) { Write-Host "==> $Message" }

function Invoke-Checked([string]$Exe, [string[]]$Arguments) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "'$Exe $($Arguments -join ' ')' failed with exit code $LASTEXITCODE" }
}

# Platform detection (pwsh also runs on Linux and macOS).
$arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
$cpu = switch ($arch) {
    'X64' { 'x86_64' }
    'Arm64' { 'aarch64' }
    default { throw "unsupported architecture: $arch" }
}
if ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop') {
    $triple = "$cpu-pc-windows-msvc"
    $isWin = $true
    $pythonExe = Join-Path $pythonDir 'python.exe'
    $venvPython = Join-Path $venvDir 'Scripts\python.exe'
} elseif ($IsMacOS) {
    $triple = "$cpu-apple-darwin"
    $isWin = $false
    $pythonExe = Join-Path $pythonDir 'bin/python3'
    $venvPython = Join-Path $venvDir 'bin/python'
} else {
    $triple = "$cpu-unknown-linux-gnu"
    $isWin = $false
    $pythonExe = Join-Path $pythonDir 'bin/python3'
    $venvPython = Join-Path $venvDir 'bin/python'
}

# 1. Embedded Python (installed, or replaced when outdated or -Force).
$current = if (Test-Path $stampFile) { (Get-Content $stampFile -Raw).Trim() } else { '' }
if (-not $Force -and (Test-Path $pythonExe) -and $current -eq $stamp) {
    Write-Step "embedded Python $PythonVersion already installed"
} else {
    $archive = "cpython-$PythonVersion+$Release-$triple-install_only.tar.gz"
    $base = "https://github.com/astral-sh/python-build-standalone/releases/download/$Release"
    # Next to the destination, so that the final move is a rename on the same volume.
    $work = Join-Path $root '.python-work'
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        Write-Step "downloading $archive"
        $archivePath = Join-Path $work $archive
        Invoke-WebRequest -Uri "$base/$($archive.Replace('+', '%2B'))" -OutFile $archivePath
        $sums = (Invoke-WebRequest -Uri "$base/SHA256SUMS").Content
        if ($sums -is [byte[]]) { $sums = [System.Text.Encoding]::UTF8.GetString($sums) }

        $line = $sums -split "`n" | Where-Object { $_ -match "\s$([regex]::Escape($archive))\s*$" } | Select-Object -First 1
        if (-not $line) { throw "no checksum published for $archive" }
        $expected = ($line -split '\s+')[0].ToLowerInvariant()
        $actual = (Get-FileHash -Algorithm SHA256 $archivePath).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { throw "checksum mismatch for $archive" }

        Write-Step "installing embedded Python into $pythonDir"
        Invoke-Checked 'tar' @('-xzf', $archivePath, '-C', $work)
        if (Test-Path $pythonDir) { Remove-Item -Recurse -Force $pythonDir }
        # A rename, not Move-Item: it would copy file by file and trip on the symbolic links.
        [System.IO.Directory]::Move((Join-Path $work 'python'), $pythonDir)
        Set-Content -Path $stampFile -Value $stamp -NoNewline
        # The venv was built on the previous interpreter: rebuild it.
        if (Test-Path $venvDir) { Remove-Item -Recurse -Force $venvDir }
    } finally {
        Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
    }
}

# 2. Virtual environment bound to the embedded Python.
Write-Step 'creating the virtual environment'
Invoke-Checked $pythonExe @('-m', 'venv', '--clear', $venvDir)

# 3. Dependencies.
Write-Step 'installing the dependencies'
Invoke-Checked $venvPython @('-m', 'pip', 'install', '--quiet', '--upgrade', 'pip')
Push-Location $root
try {
    Invoke-Checked $venvPython @('-m', 'pip', 'install', '--quiet', '-e', '.[dev]')

    # 4. Automated tests.
    Write-Step 'running the tests'
    Invoke-Checked $venvPython (@('-m', 'pytest') + $PytestArgs)
} finally {
    Pop-Location
}
