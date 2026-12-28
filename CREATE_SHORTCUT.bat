@echo off
setlocal
title Autonomous SOC Dashboard - Create Desktop Shortcut

set "PROJECT_ROOT=%~dp0"
if "%PROJECT_ROOT:~-1%"=="\" set "PROJECT_ROOT=%PROJECT_ROOT:~0,-1%"

if not exist "%PROJECT_ROOT%\scripts\create_shortcut.ps1" (
    echo [ERROR] Missing shortcut helper script: "%PROJECT_ROOT%\scripts\create_shortcut.ps1"
    pause
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%\scripts\create_shortcut.ps1" -ProjectRoot "%PROJECT_ROOT%"
set "EXIT_CODE=%ERRORLEVEL%"

echo.
pause
exit /b %EXIT_CODE%
