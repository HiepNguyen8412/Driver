@echo off
setlocal EnableExtensions
title Driver-NCS Feature 5 - GUI (VM ONLY)

set "BUILD_CONFIG=%~1"
if "%BUILD_CONFIG%"=="" set "BUILD_CONFIG=Debug"
if /i "%BUILD_CONFIG%"=="Debug" (
    set "BUILD_CONFIG=Debug"
    set "GUI_PATH=%~dp0x64\Debug\DlpGui.exe"
) else if /i "%BUILD_CONFIG%"=="Release" (
    set "BUILD_CONFIG=Release"
    set "GUI_PATH=%~dp0x64\Release\DlpMinifilter\DlpGui.exe"
) else (
    echo [FAIL] Chi ho tro Debug / Release.
    pause
    exit /b 1
)

fltmc filters >nul 2>&1
if errorlevel 1 (
    echo [FAIL] Chay RunF5Gui-VM.bat bang Run as administrator.
    pause
    exit /b 1
)

rem The GUI has a global mutex. A running V3.3 GUI would absorb the launch.
tasklist /FI "IMAGENAME eq DlpGui.exe" /NH | findstr /i /c:"DlpGui.exe" >nul
if not errorlevel 1 (
    echo [FAIL] DlpGui.exe dang chay. Thoat GUI cu trong khay he thong
    echo        va xac minh Task Manager khong con DlpGui.exe, roi chay lai.
    pause
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\Verify-F5Vm.ps1" -Phase PostInstall -Configuration "%BUILD_CONFIG%"
if errorlevel 1 (
    echo [FAIL] Khong xac minh duoc Kernel F5. Khong mo GUI de tranh trang thai gia.
    pause
    exit /b 1
)

echo [OK] GUI %BUILD_CONFIG% va Kernel F5 da san sang giao tiep. Dang mo GUI...
start "" "%GUI_PATH%"
exit /b 0
