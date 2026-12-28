param(
    [string]$ProjectRoot = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    $ProjectRoot = Split-Path -Parent $PSScriptRoot
}
$ProjectRoot = (Resolve-Path -LiteralPath $ProjectRoot).Path.TrimEnd("\")

$TargetBat = Join-Path $ProjectRoot "START.bat"
if (-not (Test-Path -LiteralPath $TargetBat)) {
    Write-Host "[ERROR] START.bat not found in: $ProjectRoot" -ForegroundColor Red
    exit 1
}

$DesktopPath = [Environment]::GetFolderPath("Desktop")
$ShortcutPath = Join-Path $DesktopPath "Autonomous SOC Dashboard.lnk"

$WshShell = New-Object -ComObject WScript.Shell
$Shortcut = $WshShell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = $TargetBat
$Shortcut.WorkingDirectory = $ProjectRoot
$Shortcut.Description = "Launch Autonomous SOC Dashboard (Backend + Frontend)"
# Use Windows built-in security shield icon from shell32.dll
$Shortcut.IconLocation = "$env:SystemRoot\System32\shell32.dll,48"
$Shortcut.Save()

Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  Desktop shortcut created successfully!" -ForegroundColor Green
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  Shortcut : $ShortcutPath"
Write-Host "  Target   : $TargetBat"
Write-Host ""
Write-Host "You can now double-click 'Autonomous SOC Dashboard' on your desktop to launch."
exit 0
