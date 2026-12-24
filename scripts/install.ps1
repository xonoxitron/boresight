# ==============================================================================
# Boresight v0.4.0 - Native Windows PowerShell Installer
# ==============================================================================
# Usage:
#   .\scripts\install.ps1
#   .\scripts\install.ps1 -EmbedderOnly
#   .\scripts\install.ps1 -EmbedderOnly -FromPack C:\packs\boresight-pack.tar.gz
#   .\scripts\install.ps1 -Uninstall
# ==============================================================================
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Boresight"),
    [string]$RepoUrl = "https://github.com/xonoxitron/boresight.git",
    [string]$RepoRef = "main",
    [string]$FromPack = "",
    [switch]$EmbedderOnly,
    [switch]$PullPack,
    [switch]$SkipAsmie,
    [switch]$SkipNative,
    [switch]$SkipFrontend,
    [switch]$SkipInit,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

function Write-Info([string]$Msg) { Write-Host "[boresight] $Msg" }
function Write-Warn([string]$Msg) { Write-Warning "[boresight] $Msg" }

if ($Uninstall) {
    $shimDir = Join-Path $InstallDir "bin"
    if (Test-Path $shimDir) {
        Remove-Item -Recurse -Force $shimDir
        Write-Info "Removed CLI shims under $shimDir. Preserved local data under $(Join-Path $InstallDir 'data')."
    } else {
        Write-Info "No Boresight shims found under $shimDir."
    }
    exit 0
}

# 1. Detect local checkout or clone into InstallDir
$RepoRoot = $null
if ($PSScriptRoot) {
    $cand = Split-Path -Parent $PSScriptRoot
    if ((Test-Path (Join-Path $cand "pyproject.toml")) -and (Test-Path (Join-Path $cand "db\schema.sql"))) {
        $RepoRoot = (Resolve-Path $cand).Path
    }
}
if (-not $RepoRoot -and (Test-Path ".\pyproject.toml") -and (Test-Path ".\db\schema.sql")) {
    $RepoRoot = (Get-Location).Path
}
if (-not $RepoRoot) {
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        throw "git is required for standalone install. Install Git for Windows and re-run."
    }
    if (Test-Path (Join-Path $InstallDir ".git")) {
        Write-Info "Updating existing checkout at $InstallDir ..."
        git -C $InstallDir fetch --depth 1 origin $RepoRef
        git -C $InstallDir checkout -q FETCH_HEAD
        git -C $InstallDir submodule update --init --recursive
    } else {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $InstallDir) | Out-Null
        Write-Info "Cloning Boresight ($RepoRef) into $InstallDir ..."
        git clone --depth 1 --branch $RepoRef --recurse-submodules $RepoUrl $InstallDir
    }
    $RepoRoot = (Resolve-Path $InstallDir).Path
}

Set-Location $RepoRoot
Write-Info "Checkout  : $RepoRoot"

# 2. Locate Python >= 3.11
$PyCmd = $null
$PyArgs = @()
foreach ($ver in @("3.12", "3.13", "3.11")) {
    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py "-$ver" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" 2>$null
        if ($LASTEXITCODE -eq 0) {
            $PyCmd = "py"
            $PyArgs = @("-$ver")
            break
        }
    }
}
if (-not $PyCmd -and (Get-Command python -ErrorAction SilentlyContinue)) {
    & python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $PyCmd = "python"
    }
}
if (-not $PyCmd) {
    throw "Python >= 3.11 is required. Install Python 3.12 from python.org or winget and re-run."
}

# 3. Create virtualenv & install Boresight
$VenvDir = Join-Path $RepoRoot ".venv"
$VenvPy  = Join-Path $VenvDir "Scripts\python.exe"
$VenvPip = Join-Path $VenvDir "Scripts\pip.exe"
$VenvCli = Join-Path $VenvDir "Scripts\boresight.exe"

if (-not (Test-Path $VenvPy)) {
    Write-Info "Creating Python virtualenv at $VenvDir ..."
    & $PyCmd @PyArgs -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) { throw "Failed to create Python virtualenv." }
}

& $VenvPy -m pip install --upgrade pip setuptools wheel
& $VenvPip install -e ".[ingest,dev]"
if ($LASTEXITCODE -ne 0) { throw "pip install failed." }

# 4. Build ASMIE v0.4.0 native DLL via CMake (MSVC portable or MinGW)
if (-not $SkipAsmie) {
    if ((Test-Path (Join-Path $RepoRoot "asmie\CMakeLists.txt")) -and (Get-Command cmake -ErrorAction SilentlyContinue)) {
        Write-Info "Building ASMIE v0.4.0 shared library (Release)..."
        cmake -S asmie -B asmie/build -DASMIE_USE_ASM=OFF -DASMIE_BUILD_SHARED=ON -DASMIE_BUILD_EXAMPLES=OFF
        if ($LASTEXITCODE -eq 0) {
            cmake --build asmie/build --config Release --parallel
            ctest --test-dir asmie/build -C Release --output-on-failure
        } else {
            Write-Warn "ASMIE CMake configure failed; continuing (embedder-only mode still works)."
        }
    } else {
        Write-Warn "Skipping ASMIE build (cmake or asmie/ submodule not found)."
    }
}

# 5. Build native C99 Int8 SIMD kernel (if gcc/clang/cl available)
if (-not $SkipNative -and (Test-Path (Join-Path $RepoRoot "backend\boresight\native\build_native.py"))) {
    $env:PYTHONPATH = Join-Path $RepoRoot "backend"
    & $VenvPy -m boresight.native.build_native
    if ($LASTEXITCODE -ne 0) {
        Write-Warn "Native SIMD build skipped; NumPy fallback will be used."
    }
}

# 6. Build offline frontend SPA when Node.js is available
if (-not $SkipFrontend) {
    if ((Get-Command npm -ErrorAction SilentlyContinue) -and (Test-Path (Join-Path $RepoRoot "frontend\package.json"))) {
        Write-Info "Building offline 5-Lens Command Deck SPA..."
        Push-Location (Join-Path $RepoRoot "frontend")
        try {
            npm ci
            npm run typecheck
            npm run build
        } finally {
            Pop-Location
        }
    } else {
        Write-Warn "Skipping frontend SPA build (npm not found)."
    }
}

# 7. Run guided onboarding (`boresight init`)
if (-not $SkipInit) {
    $initArgs = @("init")
    if ($EmbedderOnly) { $initArgs += "--embedder-only" }
    if ($FromPack) {
        $initArgs += @("--from-pack", $FromPack)
    } elseif ($PullPack) {
        $helpText = (& $VenvCli init --help 2>&1 | Out-String)
        if ($helpText -match "--pull-pack") {
            $initArgs += "--pull-pack"
        }
    }
    Write-Info "Running boresight $($initArgs -join ' ') ..."
    & $VenvCli @initArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Warn "boresight init reported pending corpus/pack step (see output above)."
    }
}

Write-Info "Installation complete!"
Write-Host ""
Write-Host "  Verify strictly offline:"
Write-Host "    `$env:BORESIGHT_OFFLINE='1'; & '$VenvCli' --version"
Write-Host "    `$env:BORESIGHT_OFFLINE='1'; & '$VenvCli' doctor --fast$(if ($EmbedderOnly) { ' --embedder-only' } else { '' })"
Write-Host "    `$env:BORESIGHT_OFFLINE='1'; & '$VenvCli' serve --host 127.0.0.1 --port 8787"
