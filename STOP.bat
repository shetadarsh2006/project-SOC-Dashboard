@echo off
setlocal
title Autonomous SOC Dashboard - Shutdown

set "PROJECT_ROOT=%~dp0"
if "%PROJECT_ROOT:~-1%"=="\" set "PROJECT_ROOT=%PROJECT_ROOT:~0,-1%"

if not exist "%PROJECT_ROOT%\scripts\stop.ps1" (
    echo [ERROR] Missing shutdown helper script: "%PROJECT_ROOT%\scripts\stop.ps1"
    pause
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%\scripts\stop.ps1" -ProjectRoot "%PROJECT_ROOT%"
set "EXIT_CODE=%ERRORLEVEL%"

if not "%EXIT_CODE%"=="0" (
    echo.
    echo [WARNING] Shutdown finished with warnings ^(exit code %EXIT_CODE%^).
    pause
    exit /b %EXIT_CODE%
)

exit /b 0
