@echo off
setlocal EnableExtensions
title Go bo USB DLP Minifilter Driver

net session >nul 2>&1
if errorlevel 1 (
    echo [LOI] Hay chay file nay bang Run as administrator.
    pause
    exit /b 1
)

echo =====================================================================
echo       GO BO USB DLP MINIFILTER DRIVER
echo =====================================================================
echo.
sc query DlpMinifilter >nul 2>&1
if errorlevel 1 (
    fltmc filters | findstr /i /c:"DlpMinifilter" >nul
    if errorlevel 1 (
        echo [i] Service va filter khong ton tai. Kiem tra tep con sot...
        goto :Cleanup
    )
)

choice /c YN /n /m "Xac nhan go bo driver? [Y/N]: "
if errorlevel 2 exit /b 0

fltmc filters | findstr /i /c:"DlpMinifilter" >nul
if not errorlevel 1 (
    echo [*] Dang unload filter...
    fltmc unload DlpMinifilter
    if errorlevel 1 (
        echo [LOI] Unload that bai. Khong tiep tuc xoa service/file.
        pause
        exit /b 1
    )
)

sc query DlpMinifilter >nul 2>&1
if not errorlevel 1 (
    sc stop DlpMinifilter >>"%~dp0UninstallDriver.log" 2>&1
    sc delete DlpMinifilter >>"%~dp0UninstallDriver.log" 2>&1
    sc query DlpMinifilter >nul 2>&1
    if not errorlevel 1 (
        echo [LOI] Service van con trong Service Control Manager.
        echo Xem "%~dp0UninstallDriver.log".
        pause
        exit /b 1
    )
)

:Cleanup
reg delete "HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter" /f >>"%~dp0UninstallDriver.log" 2>&1
if exist "%windir%\System32\drivers\DlpMinifilter.sys" (
    del /f /q "%windir%\System32\drivers\DlpMinifilter.sys" >>"%~dp0UninstallDriver.log" 2>&1
)

fltmc filters | findstr /i /c:"DlpMinifilter" >nul
if not errorlevel 1 goto :verifyfail
sc query DlpMinifilter >nul 2>&1
if not errorlevel 1 goto :verifyfail
if exist "%windir%\System32\drivers\DlpMinifilter.sys" goto :verifyfail
reg query "HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter" >nul 2>&1
if not errorlevel 1 goto :verifyfail

echo [OK] Da xac minh: filter, service, registry va file SYS da duoc go.
pause
exit /b 0

:verifyfail
echo [LOI] Go bo chua sach. Kiem tra "%~dp0UninstallDriver.log" va khoi dong lai neu file dang duoc su dung.
pause
exit /b 1
