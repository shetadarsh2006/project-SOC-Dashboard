param(
    [string]$ProjectRoot = "",
    [switch]$QuietExit
)

$ErrorActionPreference = "Continue"

if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    $ProjectRoot = Split-Path -Parent $PSScriptRoot
}
$ProjectRoot = (Resolve-Path -LiteralPath $ProjectRoot).Path.TrimEnd("\")
$PidFile = Join-Path $ProjectRoot ".soc_pids.json"

function Get-ChildProcessIds {
    param([int]$ParentPid)
    $result = New-Object System.Collections.Generic.List[int]
    try {
        $children = Get-CimInstance Win32_Process -Filter "ParentProcessId = $ParentPid" -ErrorAction SilentlyContinue
        foreach ($child in $children) {
            $childId = [int]$child.ProcessId
            # Recurse first so we stop descendants bottom-up
            foreach ($grandChildId in (Get-ChildProcessIds -ParentPid $childId)) {
                $result.Add($grandChildId)
            }
            $result.Add($childId)
        }
    } catch {
        # Fallback silently if CIM is unavailable
    }
    return $result
}

function Test-ProcessMatchesService {
    param(
        [int]$ProcessId,
        [string]$ExpectedStartTime,
        [string]$ExpectedMarker
    )

    $proc = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $proc) {
        return $false
    }

    # Verify start time if recorded (prevents killing reused PIDs)
    if (-not [string]::IsNullOrWhiteSpace($ExpectedStartTime)) {
        try {
            $recorded = [DateTime]::Parse($ExpectedStartTime)
            $actual = $proc.StartTime
            if ([Math]::Abs(($actual - $recorded).TotalSeconds) -gt 5) {
                Write-Host "  [SKIP] PID $ProcessId start time does not match recorded service (PID reused)." -ForegroundColor Yellow
                return $false
            }
        } catch {
            # Continue to command-line verification
        }
    }

    # Verify command line contains expected marker (uvicorn or http.server)
    if (-not [string]::IsNullOrWhiteSpace($ExpectedMarker)) {
        try {
            $cim = Get-CimInstance Win32_Process -Filter "ProcessId = $ProcessId" -ErrorAction SilentlyContinue
            if ($cim -and $cim.CommandLine) {
                if ($cim.CommandLine -notlike "*$ExpectedMarker*") {
                    Write-Host "  [SKIP] PID $ProcessId command line does not match '$ExpectedMarker'." -ForegroundColor Yellow
                    return $false
                }
            }
        } catch {
            # If CIM is unavailable, rely on start-time check above
        }
    }

    return $true
}

function Stop-ServiceTree {
    param(
        [string]$Label,
        $Record
    )

    if (-not $Record -or -not $Record.pid) {
        Write-Host "  [INFO] No recorded PID for $Label." -ForegroundColor Gray
        return $true
    }

    $targetPid = [int]$Record.pid
    $marker = [string]$Record.marker
    $startTime = [string]$Record.start_time

    $existing = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
    if (-not $existing) {
        Write-Host "  [OK] $Label (PID $targetPid) is already stopped." -ForegroundColor Green
        return $true
    }

    if (-not (Test-ProcessMatchesService -ProcessId $targetPid -ExpectedStartTime $startTime -ExpectedMarker $marker)) {
        Write-Host "  [WARNING] Refusing to stop PID $targetPid for safety (not verified as $Label)." -ForegroundColor Yellow
        return $false
    }

    Write-Host "  Stopping $Label (PID $targetPid and child processes)..." -ForegroundColor Cyan

    # Gather descendant PIDs first (handles Windows .venv python launcher -> real python child)
    $childPids = Get-ChildProcessIds -ParentPid $targetPid

    # Stop children bottom-up, then stop the recorded parent
    foreach ($childId in $childPids) {
        $childProc = Get-Process -Id $childId -ErrorAction SilentlyContinue
        if ($childProc) {
            Stop-Process -Id $childId -Force -ErrorAction SilentlyContinue
        }
    }

    Stop-Process -Id $targetPid -Force -ErrorAction SilentlyContinue

    # Briefly confirm termination
    $stopped = $false
    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Milliseconds 200
        if (-not (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) {
            $stopped = $true
            break
        }
    }

    if ($stopped) {
        Write-Host "  [OK] $Label stopped cleanly." -ForegroundColor Green
        return $true
    } else {
        Write-Host "  [WARNING] $Label (PID $targetPid) may still be running." -ForegroundColor Red
        return $false
    }
}

Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "           AUTONOMOUS SOC DASHBOARD - SHUTDOWN" -ForegroundColor Cyan
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "Project directory : $ProjectRoot"
Write-Host ""

if (-not (Test-Path -LiteralPath $PidFile)) {
    Write-Host "[INFO] No tracked Autonomous SOC Dashboard processes found (.soc_pids.json missing)." -ForegroundColor Yellow
    Write-Host "       Nothing was stopped. Unrelated Python processes were left untouched." -ForegroundColor Gray
    if (-not $QuietExit) {
        Start-Sleep -Seconds 2
    }
    exit 0
}

try {
    $state = Get-Content -LiteralPath $PidFile -Raw | ConvertFrom-Json
} catch {
    Write-Host "[ERROR] Could not read .soc_pids.json: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

$allOk = $true
$frontendOk = Stop-ServiceTree -Label "Frontend Server" -Record $state.frontend
$backendOk = Stop-ServiceTree -Label "FastAPI Backend" -Record $state.backend

if (-not ($frontendOk -and $backendOk)) {
    $allOk = $false
}

# Remove PID tracking file only when tracked services are handled cleanly
if ($allOk) {
    Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
}

Write-Host ""
if ($allOk) {
    Write-Host "==============================================================" -ForegroundColor Green
    Write-Host "     AUTONOMOUS SOC DASHBOARD STOPPED CLEANLY" -ForegroundColor Green
    Write-Host "==============================================================" -ForegroundColor Green
    if (-not $QuietExit) {
        Start-Sleep -Seconds 2
    }
    exit 0
} else {
    Write-Host "Shutdown completed with warnings. Review the messages above." -ForegroundColor Yellow
    exit 1
}
