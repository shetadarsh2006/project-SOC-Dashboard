@echo off
setlocal
title Autonomous SOC Dashboard - Startup

set "PROJECT_ROOT=%~dp0"
if "%PROJECT_ROOT:~-1%"=="\" set "PROJECT_ROOT=%PROJECT_ROOT:~0,-1%"

if not exist "%PROJECT_ROOT%\scripts\start.ps1" (
    echo [ERROR] Missing startup helper script: "%PROJECT_ROOT%\scripts\start.ps1"
    echo Please make sure you extracted or cloned the complete project folder.
    pause
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%\scripts\start.ps1" -ProjectRoot "%PROJECT_ROOT%"
set "EXIT_CODE=%ERRORLEVEL%"

if not "%EXIT_CODE%"=="0" (
    echo.
    echo [ERROR] Startup failed ^(exit code %EXIT_CODE%^). Review the messages above.
    pause
    exit /b %EXIT_CODE%
)

exit /b 0
