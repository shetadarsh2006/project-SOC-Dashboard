param(
    [string]$ProjectRoot = "",
    [switch]$NoBrowser,
    [switch]$QuietExit
)

$ErrorActionPreference = "Stop"

# ==============================================================================
# Configuration (relative to project root)
# ==============================================================================
if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    $ProjectRoot = Split-Path -Parent $PSScriptRoot
}
$ProjectRoot = (Resolve-Path -LiteralPath $ProjectRoot).Path.TrimEnd("\")

$BackendHost = "127.0.0.1"
$BackendPort = 8000
$FrontendHost = "127.0.0.1"
$FrontendPort = 8080

$VenvDir = Join-Path $ProjectRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$BackendDir = Join-Path $ProjectRoot "backend"
$FrontendDir = Join-Path $ProjectRoot "frontend"
$RequirementsFile = Join-Path $ProjectRoot "requirements.txt"
$PidFile = Join-Path $ProjectRoot ".soc_pids.json"

$BackendUrl = "http://${BackendHost}:${BackendPort}"
$BackendHealthUrl = "${BackendUrl}/api/system/health"
$FrontendUrl = "http://${FrontendHost}:${FrontendPort}"
$DashboardUrl = "${FrontendUrl}/index.html"

# ==============================================================================
# Helper Functions
# ==============================================================================
function Test-PythonExecutable {
    param([string]$ExePath, [string[]]$PrefixArgs = @())
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $null = & $ExePath @PrefixArgs -c "import sys; print(sys.executable)" 2>$null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Test-PortInUse {
    param([string]$HostAddress, [int]$Port)
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect($HostAddress, $Port, $null, $null)
        $connected = $async.AsyncWaitHandle.WaitOne(400, $false)
        if ($connected -and $client.Connected) {
            $client.EndConnect($async) | Out-Null
            $client.Close()
            return $true
        }
        $client.Close()
        return $false
    } catch {
        return $false
    }
}

function Get-PortOwnerInfo {
    param([int]$Port)
    try {
        $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($conn -and $conn.OwningProcess) {
            $proc = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
            if ($proc) {
                return "PID $($proc.Id) ($($proc.ProcessName))"
            }
            return "PID $($conn.OwningProcess)"
        }
    } catch {
        # Fallback if Get-NetTCPConnection is unavailable
    }
    return "unknown process"
}

function Test-BackendHealthy {
    param([string]$Url)
    try {
        $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
        if ($resp.StatusCode -eq 200 -and $resp.Content -match '"gateway"' -and $resp.Content -match '"services"') {
            return $true
        }
        return $false
    } catch {
        return $false
    }
}

function Test-FrontendHealthy {
    param([string]$Url)
    try {
        $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
        if ($resp.StatusCode -eq 200 -and $resp.Content -match 'Autonomous SOC Dashboard') {
            return $true
        }
        return $false
    } catch {
        return $false
    }
}

function Read-PidState {
    if (Test-Path -LiteralPath $PidFile) {
        try {
            return Get-Content -LiteralPath $PidFile -Raw | ConvertFrom-Json
        } catch {
            return $null
        }
    }
    return $null
}

function Save-PidState {
    param($State)
    $State | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $PidFile -Encoding UTF8
}

# ==============================================================================
# Banner & Project Validation
# ==============================================================================
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "           AUTONOMOUS SOC DASHBOARD - STARTUP" -ForegroundColor Cyan
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "Project directory : $ProjectRoot"

if (-not (Test-Path -LiteralPath (Join-Path $BackendDir "main.py"))) {
    Write-Host "[ERROR] Backend entry point not found: backend\main.py" -ForegroundColor Red
    exit 1
}

if (-not (Test-Path -LiteralPath (Join-Path $FrontendDir "index.html"))) {
    Write-Host "[ERROR] Frontend entry point not found: frontend\index.html" -ForegroundColor Red
    exit 1
}

# ==============================================================================
# 1. Detect Python & Activate Virtual Environment (.venv)
# ==============================================================================
Write-Host ""
Write-Host "[1/5] Checking Python environment..." -ForegroundColor Yellow

$PythonExe = $null
$PythonPrefixArgs = @()

if (Test-Path -LiteralPath $VenvPython) {
    if (Test-PythonExecutable -ExePath $VenvPython) {
        $PythonExe = $VenvPython
        # Activate .venv for this process and all child processes
        $env:VIRTUAL_ENV = $VenvDir
        $env:PATH = (Join-Path $VenvDir "Scripts") + ";" + $env:PATH
        Write-Host "  [OK] Activated virtual environment: .venv" -ForegroundColor Green
    } else {
        Write-Host "  [WARNING] .venv\Scripts\python.exe exists but could not be executed." -ForegroundColor Yellow
    }
}

if (-not $PythonExe) {
    $cmdPython = Get-Command python -ErrorAction SilentlyContinue
    if ($cmdPython -and ($cmdPython.Source -notlike "*\WindowsApps\python.exe")) {
        if (Test-PythonExecutable -ExePath $cmdPython.Source) {
            $PythonExe = $cmdPython.Source
            Write-Host "  [OK] Using system Python: $PythonExe" -ForegroundColor Green
        }
    }
}

if (-not $PythonExe) {
    $cmdPy = Get-Command py -ErrorAction SilentlyContinue
    if ($cmdPy) {
        if (Test-PythonExecutable -ExePath $cmdPy.Source -PrefixArgs @("-3")) {
            $PythonExe = $cmdPy.Source
            $PythonPrefixArgs = @("-3")
            Write-Host "  [OK] Using Python launcher: py -3" -ForegroundColor Green
        }
    }
}

if (-not $PythonExe) {
    Write-Host "[ERROR] No working Python interpreter was found." -ForegroundColor Red
    Write-Host "Please install Python 3.10+ (checking 'Add Python to PATH') or create .venv." -ForegroundColor Red
    Write-Host "Download: https://www.python.org/downloads/" -ForegroundColor Gray
    exit 1
}

$pyVer = (& $PythonExe @PythonPrefixArgs --version 2>&1).ToString().Trim()
Write-Host "  [INFO] Python runtime: $pyVer" -ForegroundColor Gray

# ==============================================================================
# 2. Check & Install Required Dependencies (Only When Missing)
# ==============================================================================
Write-Host ""
Write-Host "[2/5] Checking required Python packages..." -ForegroundColor Yellow

$depCheckCmd = "import fastapi, uvicorn, pydantic, numpy; from sklearn.ensemble import IsolationForest"
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& $PythonExe @PythonPrefixArgs -c $depCheckCmd 2>$null
$depExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap

if ($depExit -eq 0) {
    Write-Host "  [OK] All required packages are already installed." -ForegroundColor Green
} else {
    Write-Host "  [INFO] One or more required packages are missing." -ForegroundColor Yellow
    if (-not (Test-Path -LiteralPath $RequirementsFile)) {
        Write-Host "[ERROR] requirements.txt not found at: $RequirementsFile" -ForegroundColor Red
        exit 1
    }

    Write-Host "  [INFO] Installing packages from requirements.txt..." -ForegroundColor Cyan
    & $PythonExe @PythonPrefixArgs -m pip install -r $RequirementsFile
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] Failed to install dependencies from requirements.txt." -ForegroundColor Red
        Write-Host "  - Check your internet connection and retry START.bat." -ForegroundColor Gray
        Write-Host "  - Or install manually: `"$PythonExe`" -m pip install -r requirements.txt" -ForegroundColor Gray
        exit 1
    }

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $PythonExe @PythonPrefixArgs -c $depCheckCmd 2>$null
    $recheckExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($recheckExit -ne 0) {
        Write-Host "[ERROR] Dependencies were installed, but importing required modules still failed." -ForegroundColor Red
        exit 1
    }
    Write-Host "  [OK] Dependencies installed successfully." -ForegroundColor Green
}

# ==============================================================================
# 3. Check Existing Instances / Ports & Start Backend (FastAPI + Uvicorn)
# ==============================================================================
Write-Host ""
Write-Host "[3/5] Starting FastAPI backend on $BackendUrl ..." -ForegroundColor Yellow

$ExistingState = Read-PidState
$BackendRecord = $null
$BackendProc = $null

if (Test-PortInUse -HostAddress $BackendHost -Port $BackendPort) {
    if (Test-BackendHealthy -Url $BackendHealthUrl) {
        Write-Host "  [OK] Autonomous SOC Backend is already running on $BackendUrl (skipping duplicate launch)." -ForegroundColor Green
        if ($ExistingState -and $ExistingState.backend) {
            $BackendRecord = $ExistingState.backend
        }
    } else {
        $owner = Get-PortOwnerInfo -Port $BackendPort
        Write-Host "[ERROR] Port $BackendPort is already occupied by another application ($owner)." -ForegroundColor Red
        Write-Host "  Close that application or update `$BackendPort in scripts\start.ps1." -ForegroundColor Gray
        exit 1
    }
} else {
    $backendArgs = @($PythonPrefixArgs + @("-m", "uvicorn", "main:app", "--host", $BackendHost, "--port", "$BackendPort"))
    $BackendProc = Start-Process `
        -FilePath $PythonExe `
        -ArgumentList $backendArgs `
        -WorkingDirectory $BackendDir `
        -WindowStyle Minimized `
        -PassThru

    $BackendRecord = [ordered]@{
        pid               = $BackendProc.Id
        start_time        = $BackendProc.StartTime.ToString("o")
        host              = $BackendHost
        port              = $BackendPort
        url               = $BackendUrl
        marker            = "uvicorn"
        started_by_script = $true
    }
    Write-Host "  [INFO] Backend process launched (PID $($BackendProc.Id))." -ForegroundColor Gray
}

# ==============================================================================
# 4. Check Existing Instances / Ports & Start Frontend Static Server
# ==============================================================================
Write-Host ""
Write-Host "[4/5] Starting frontend server on $FrontendUrl ..." -ForegroundColor Yellow

$FrontendRecord = $null
$FrontendProc = $null

if (Test-PortInUse -HostAddress $FrontendHost -Port $FrontendPort) {
    if (Test-FrontendHealthy -Url $DashboardUrl) {
        Write-Host "  [OK] Autonomous SOC Frontend is already running on $FrontendUrl (skipping duplicate launch)." -ForegroundColor Green
        if ($ExistingState -and $ExistingState.frontend) {
            $FrontendRecord = $ExistingState.frontend
        }
    } else {
        $owner = Get-PortOwnerInfo -Port $FrontendPort
        Write-Host "[ERROR] Port $FrontendPort is already occupied by another application ($owner)." -ForegroundColor Red
        Write-Host "  Close that application or update `$FrontendPort in scripts\start.ps1." -ForegroundColor Gray
        exit 1
    }
} else {
    $frontendArgs = @($PythonPrefixArgs + @("-m", "http.server", "$FrontendPort", "--bind", $FrontendHost))
    $FrontendProc = Start-Process `
        -FilePath $PythonExe `
        -ArgumentList $frontendArgs `
        -WorkingDirectory $FrontendDir `
        -WindowStyle Minimized `
        -PassThru

    $FrontendRecord = [ordered]@{
        pid               = $FrontendProc.Id
        start_time        = $FrontendProc.StartTime.ToString("o")
        host              = $FrontendHost
        port              = $FrontendPort
        url               = $FrontendUrl
        marker            = "http.server"
        started_by_script = $true
    }
    Write-Host "  [INFO] Frontend process launched (PID $($FrontendProc.Id))." -ForegroundColor Gray
}

# Save runtime PID state immediately so STOP.bat can manage started processes
$RuntimeState = [ordered]@{
    project_root = $ProjectRoot
    updated_at   = (Get-Date).ToString("o")
    backend      = $BackendRecord
    frontend     = $FrontendRecord
}
Save-PidState -State $RuntimeState

# ==============================================================================
# 5. Wait Until Services Are Ready, Then Open Default Browser
# ==============================================================================
Write-Host ""
Write-Host "[5/5] Waiting for backend and frontend to become ready..." -ForegroundColor Yellow

$backendReady = $false
$maxBackendWaitSec = 45
$backendStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

while ($backendStopwatch.Elapsed.TotalSeconds -lt $maxBackendWaitSec) {
    if ($BackendProc -and $BackendProc.HasExited) {
        Write-Host "[ERROR] Backend exited unexpectedly (exit code $($BackendProc.ExitCode))." -ForegroundColor Red
        Write-Host "  Check backend\main.py or run manually inside backend\ to inspect the traceback." -ForegroundColor Gray
        exit 1
    }
    if (Test-BackendHealthy -Url $BackendHealthUrl) {
        $backendReady = $true
        break
    }
    Start-Sleep -Milliseconds 500
}

if (-not $backendReady) {
    Write-Host "[ERROR] Backend did not become ready within $maxBackendWaitSec seconds at $BackendHealthUrl" -ForegroundColor Red
    Write-Host "  Check the minimized backend console window for errors. You can clean up with STOP.bat." -ForegroundColor Gray
    exit 1
}
Write-Host "  [OK] Backend is ready: $BackendUrl" -ForegroundColor Green

$frontendReady = $false
$maxFrontendWaitSec = 15
$frontendStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

while ($frontendStopwatch.Elapsed.TotalSeconds -lt $maxFrontendWaitSec) {
    if ($FrontendProc -and $FrontendProc.HasExited) {
        Write-Host "[ERROR] Frontend server exited unexpectedly (exit code $($FrontendProc.ExitCode))." -ForegroundColor Red
        exit 1
    }
    if (Test-FrontendHealthy -Url $DashboardUrl) {
        $frontendReady = $true
        break
    }
    Start-Sleep -Milliseconds 400
}

if (-not $frontendReady) {
    Write-Host "[ERROR] Frontend did not become ready within $maxFrontendWaitSec seconds at $DashboardUrl" -ForegroundColor Red
    Write-Host "  Check the minimized frontend console window for errors. You can clean up with STOP.bat." -ForegroundColor Gray
    exit 1
}
Write-Host "  [OK] Frontend is ready: $FrontendUrl" -ForegroundColor Green

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "     AUTONOMOUS SOC DASHBOARD IS UP AND RUNNING!" -ForegroundColor Green
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  Dashboard : $DashboardUrl"
Write-Host "  API Docs  : ${BackendUrl}/docs"
Write-Host "  Stop App  : Double-click STOP.bat"
Write-Host ""

if (-not $NoBrowser) {
    Write-Host "Opening SOC Dashboard in your default browser..." -ForegroundColor Cyan
    Start-Process $DashboardUrl
}

if (-not $QuietExit) {
    Start-Sleep -Seconds 3
}
exit 0
