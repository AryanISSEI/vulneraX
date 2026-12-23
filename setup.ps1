<#
.SYNOPSIS
    VulneraX v2.3.1 Setup, Verification & Launcher Script (Windows)

.DESCRIPTION
    Checks prerequisites, sets up the Python virtual environment and Node modules,
    copies .env.example if needed, and optionally runs tests, builds the Windows
    installer, or launches the backend + frontend dev servers.

.EXAMPLE
    .\setup.ps1                 # Install backend & frontend dependencies
    .\setup.ps1 -Run            # Setup (if needed) and launch backend + frontend
    .\setup.ps1 -Verify         # Run all backend & frontend automated checks
    .\setup.ps1 -Desktop        # Install PyWebView desktop dependencies
    .\setup.ps1 -BuildInstaller # Build dist\VulneraX_Setup.exe via PyInstaller + Inno Setup
#>

[CmdletBinding()]
param(
    [switch]$Desktop,
    [switch]$Run,
    [switch]$Verify,
    [switch]$BuildInstaller,
    [switch]$SkipInstall
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendDir  = Join-Path $ProjectRoot "backend"
$FrontendDir = Join-Path $ProjectRoot "frontend"
$VenvDir     = Join-Path $BackendDir ".venv"
$VenvPython  = Join-Path $VenvDir "Scripts\python.exe"

function Write-Step($msg) {
    Write-Host "`n[+] $msg" -ForegroundColor Cyan
}

function Write-Ok($msg) {
    Write-Host "    [OK] $msg" -ForegroundColor Green
}

function Write-Warn($msg) {
    Write-Host "    [WARN] $msg" -ForegroundColor Yellow
}

function Fail($msg) {
    Write-Host "`n[ERROR] $msg" -ForegroundColor Red
    exit 1
}

function Find-Python {
    foreach ($candidate in @("python", "py -3.11", "py -3")) {
        $parts = $candidate.Split(" ")
        $exe = $parts[0]
        $argsList = @()
        if ($parts.Length -gt 1) { $argsList = $parts[1..($parts.Length - 1)] }
        if (Get-Command $exe -ErrorAction SilentlyContinue) {
            try {
                $verOut = & $exe @argsList -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null
                if ($LASTEXITCODE -eq 0 -and $verOut) {
                    $ver = [version]"$verOut.0"
                    if ($ver -ge [version]"3.11.0") {
                        return @{ Exe = $exe; Args = $argsList; Version = $verOut.Trim() }
                    }
                }
            } catch { }
        }
    }
    return $null
}

Write-Host "============================================================" -ForegroundColor Magenta
Write-Host "         VulneraX v2.3.1 — Setup & Verification             " -ForegroundColor Magenta
Write-Host "============================================================" -ForegroundColor Magenta

# 1. Check prerequisites
Write-Step "Checking prerequisites..."
if (-not (Test-Path $VenvPython)) {
    $pyInfo = Find-Python
    if (-not $pyInfo) {
        Fail "Python 3.11+ is required but was not found on PATH. Install from https://www.python.org/downloads/"
    }
    Write-Ok "Python $($pyInfo.Version) found ($($pyInfo.Exe))."
} else {
    $venvVer = (& $VenvPython -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')").Trim()
    Write-Ok "Existing virtualenv Python $venvVer found at $VenvDir"
}

if (-not (Get-Command "node" -ErrorAction SilentlyContinue)) {
    Fail "Node.js 18+ is required but was not found on PATH. Install from https://nodejs.org/"
}
$nodeVer = (node -v).Trim()
Write-Ok "Node.js $nodeVer found."

if (-not (Get-Command "npm" -ErrorAction SilentlyContinue)) {
    Fail "npm is required but was not found on PATH."
}
$npmVer = (npm -v).Trim()
Write-Ok "npm $npmVer found."

if (Get-Command "nmap" -ErrorAction SilentlyContinue) {
    Write-Ok "Nmap found in PATH."
} elseif (Test-Path "C:\Program Files (x86)\Nmap\nmap.exe") {
    Write-Ok "Nmap found at C:\Program Files (x86)\Nmap\nmap.exe"
} else {
    Write-Warn "Nmap not found (optional — VulneraX will fall back to async socket scanning). Install from https://nmap.org/download"
}

# 2. Python virtualenv & dependencies
if (-not $SkipInstall) {
    Write-Step "Setting up Python virtual environment..."
    if (-not (Test-Path $VenvPython)) {
        $pyInfo = Find-Python
        $createArgs = @()
        if ($pyInfo.Args) { $createArgs += $pyInfo.Args }
        $createArgs += @("-m", "venv", $VenvDir)
        & $pyInfo.Exe @createArgs
        if ($LASTEXITCODE -ne 0) { Fail "Failed to create Python virtual environment." }
        Write-Ok "Created virtualenv at $VenvDir"
    }

    $reqFile = if ($Desktop -or $BuildInstaller) {
        Join-Path $ProjectRoot "requirements_desktop.txt"
    } else {
        Join-Path $BackendDir "requirements.txt"
    }

    Write-Step "Installing Python dependencies from $(Split-Path -Leaf $reqFile)..."
    & $VenvPython -m pip install --upgrade pip --quiet
    & $VenvPython -m pip install -r $reqFile
    if ($LASTEXITCODE -ne 0) { Fail "Failed to install Python dependencies." }
    if ($BuildInstaller) {
        Write-Step "Ensuring PyInstaller is installed..."
        & $VenvPython -m pip install "pyinstaller>=6.0"
        if ($LASTEXITCODE -ne 0) { Fail "Failed to install PyInstaller." }
    }
    Write-Ok "Python dependencies installed."

    # 3. Frontend npm dependencies
    Write-Step "Installing frontend dependencies..."
    Push-Location $FrontendDir
    try {
        npm install
        if ($LASTEXITCODE -ne 0) { Fail "npm install failed." }
        Write-Ok "Frontend dependencies installed."
    } finally {
        Pop-Location
    }
}

# 4. Environment file
$envExample = Join-Path $ProjectRoot ".env.example"
$backendEnv = Join-Path $BackendDir ".env"
if ((Test-Path $envExample) -and -not (Test-Path $backendEnv)) {
    Copy-Item $envExample $backendEnv
    Write-Ok "Created backend\.env from .env.example (optional: add GEMINI_API_KEY)."
}

# 5. Verification mode
if ($Verify) {
    Write-Step "Running backend scanner capability check (V01-V10 / 15 scanners)..."
    & $VenvPython (Join-Path $BackendDir "tests\test_benchmark.py")
    if ($LASTEXITCODE -ne 0) { Fail "Backend capability benchmark failed." }

    Write-Step "Running backend live DAST benchmark..."
    & $VenvPython (Join-Path $BackendDir "tests\test_benchmark_live.py")
    if ($LASTEXITCODE -ne 0) { Fail "Backend live benchmark failed." }

    Write-Step "Running backend API & feature test suite..."
    & $VenvPython -m pytest (Join-Path $BackendDir "tests\test_api_and_features.py") -v
    if ($LASTEXITCODE -ne 0) { Fail "Backend API & feature tests failed." }

    Write-Step "Running frontend tests, linter, and production build..."
    Push-Location $FrontendDir
    try {
        npm test
        if ($LASTEXITCODE -ne 0) { Fail "Frontend unit tests failed." }
        npm run lint
        if ($LASTEXITCODE -ne 0) { Fail "Frontend lint failed." }
        npm run build
        if ($LASTEXITCODE -ne 0) { Fail "Frontend build failed." }
    } finally {
        Pop-Location
    }
    Write-Ok "All verification checks passed!"
}

# 6. Desktop Installer build
if ($BuildInstaller) {
    Write-Step "Building desktop bundle and Windows Setup installer..."
    & $VenvPython (Join-Path $ProjectRoot "build_desktop.py") --installer
    if ($LASTEXITCODE -ne 0) { Fail "Desktop installer build failed." }
    Write-Ok "Installer ready at dist\VulneraX_Setup.exe"
}

# 7. Launch web stack
if ($Run) {
    Write-Step "Starting VulneraX Backend (http://127.0.0.1:8000)..."
    Start-Process -FilePath $VenvPython -ArgumentList @("-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", "8000", "--reload") -WorkingDirectory $BackendDir

    Write-Step "Starting VulneraX Frontend (http://localhost:5173)..."
    Start-Process -FilePath "npm.cmd" -ArgumentList @("run", "dev") -WorkingDirectory $FrontendDir

    Start-Sleep -Seconds 3
    Write-Ok "Opening http://localhost:5173 in your default browser..."
    Start-Process "http://localhost:5173"
}

Write-Host "`n============================================================" -ForegroundColor Green
Write-Host "  [DONE] VulneraX setup complete." -ForegroundColor Green
if (-not $Run -and -not $Verify -and -not $BuildInstaller) {
    Write-Host "  Run '.\setup.ps1 -Run' to launch the app." -ForegroundColor Gray
    Write-Host "  Run '.\setup.ps1 -Verify' to run all checks." -ForegroundColor Gray
}
Write-Host "============================================================`n" -ForegroundColor Green
