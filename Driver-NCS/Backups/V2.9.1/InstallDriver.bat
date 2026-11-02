@echo off
setlocal EnableExtensions
title Cai dat USB DLP Minifilter Driver
color 0A
pushd "%~dp0"
set "LOGFILE=%~dp0InstallDriver.log"
>"%LOGFILE%" echo InstallDriver started %DATE% %TIME%

echo =====================================================================
echo       CAI DAT USB DLP MINIFILTER DRIVER
echo       Nhat ky: "%LOGFILE%"
echo =====================================================================
echo.

net session >nul 2>&1
if errorlevel 1 (
    echo [LOI] Can chay bang Run as administrator.
    >>"%LOGFILE%" echo ERROR: Not elevated.
    goto :fail
)

set "DRV_DIR=%~dp0"
if not exist "%DRV_DIR%DlpMinifilter.sys" if exist "%~dp0x64\Release\DlpMinifilter\DlpMinifilter.sys" set "DRV_DIR=%~dp0x64\Release\DlpMinifilter\"
if not exist "%DRV_DIR%DlpMinifilter.sys" if exist "%~dp0DlpMinifilter\DlpMinifilter.sys" set "DRV_DIR=%~dp0DlpMinifilter\"
if not exist "%DRV_DIR%DlpMinifilter.sys" if exist "%~dp0..\..\Driver\DlpMinifilter.sys" set "DRV_DIR=%~dp0..\..\Driver\"
if not exist "%DRV_DIR%DlpMinifilter.sys" if exist "%~dp0..\..\..\Driver\DlpMinifilter.sys" set "DRV_DIR=%~dp0..\..\..\Driver\"
echo [*] Thu muc driver: "%DRV_DIR%"
if not exist "%DRV_DIR%DlpMinifilter.sys" (
    echo [LOI] Khong tim thay DlpMinifilter.sys.
    >>"%LOGFILE%" echo ERROR: DlpMinifilter.sys not found. Searched "%DRV_DIR%".
    goto :fail
)
echo.
echo [*] Kiem tra Windows Test Mode truoc khi thay doi driver...
bcdedit /enum {current} >>"%LOGFILE%" 2>&1
bcdedit /enum {current} | findstr /i /r /c:"testsigning *Yes" >nul
if errorlevel 1 (
    echo [LOI] Windows chua bat Test Mode cho driver test-signed.
    echo Tat Secure Boot trong cau hinh VM, chay "bcdedit /set testsigning on" bang quyen Admin, khoi dong lai VM roi cai lai.
    >>"%LOGFILE%" echo ERROR: TESTSIGNING is not enabled. Driver installation was stopped before unloading or replacing any driver.
    goto :fail
)
>>"%LOGFILE%" echo Test signing mode: enabled.
echo.
echo [1/6] Dang nap test certificate neu co...
if exist "%DRV_DIR%DlpMinifilter.cer" (
    certutil -addstore -f Root "%DRV_DIR%DlpMinifilter.cer" >>"%LOGFILE%" 2>&1
    if errorlevel 1 echo [CANH BAO] Khong nap duoc Root certificate; xem log.
    certutil -addstore -f TrustedPublisher "%DRV_DIR%DlpMinifilter.cer" >>"%LOGFILE%" 2>&1
    if errorlevel 1 echo [CANH BAO] Khong nap duoc TrustedPublisher certificate; xem log.
) else echo [i] Khong co .cer trong thu muc driver.

echo.
echo [2/6] Dang go ban driver cu neu dang chay...
fltmc unload DlpMinifilter >>"%LOGFILE%" 2>&1
sc stop DlpMinifilter >>"%LOGFILE%" 2>&1
timeout /t 1 /nobreak >nul
fltmc filters | findstr /i /c:"DlpMinifilter" >nul
if not errorlevel 1 (
    echo [LOI] Ban driver cu van con duoc nap; khong the dam bao thay bang ban moi.
    >>"%LOGFILE%" echo ERROR: old filter still loaded after unload attempt.
    goto :fail
)

echo.
echo [3/6] Dang copy driver vao System32\drivers...
copy /y "%DRV_DIR%DlpMinifilter.sys" "%windir%\System32\drivers\DlpMinifilter.sys" >>"%LOGFILE%" 2>&1
if errorlevel 1 (
    echo [LOI] Copy driver that bai. Xem InstallDriver.log.
    >>"%LOGFILE%" echo ERROR: copy failed.
    goto :fail
)
fc /b "%DRV_DIR%DlpMinifilter.sys" "%windir%\System32\drivers\DlpMinifilter.sys" >nul 2>&1
if errorlevel 1 (
    echo [LOI] File driver dich khong trung khop sau khi copy.
    >>"%LOGFILE%" echo ERROR: installed SYS does not match source.
    goto :fail
)

echo.
echo [4/6] Dang tao/cau hinh service...
sc query DlpMinifilter >nul 2>&1
if errorlevel 1 (
    sc create DlpMinifilter type= filesys binPath= "\SystemRoot\System32\drivers\DlpMinifilter.sys" start= auto error= normal depend= FltMgr group= "FSFilter Activity Monitor" displayname= "USB DLP Minifilter Driver" >>"%LOGFILE%" 2>&1
    if errorlevel 1 (
        echo [LOI] Khong tao duoc service DlpMinifilter. Xem InstallDriver.log.
        >>"%LOGFILE%" echo ERROR: sc create failed.
        goto :fail
    )
) else (
    sc config DlpMinifilter start= auto binPath= "\SystemRoot\System32\drivers\DlpMinifilter.sys" group= "FSFilter Activity Monitor" depend= FltMgr >>"%LOGFILE%" 2>&1
    if errorlevel 1 (
        echo [LOI] Khong cap nhat duoc service DlpMinifilter. Xem InstallDriver.log.
        >>"%LOGFILE%" echo ERROR: sc config failed.
        goto :fail
    )
)

echo.
echo [5/6] Dang cau hinh minifilter altitude...
reg add "HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter" /v SupportedFeatures /t REG_DWORD /d 3 /f >>"%LOGFILE%" 2>&1 || goto :regfail
reg add "HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\DlpMinifilter.sys" /f >>"%LOGFILE%" 2>&1 || goto :regfail
reg add "HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter\Instances" /v DefaultInstance /t REG_SZ /d "DlpMinifilter - Top Instance" /f >>"%LOGFILE%" 2>&1 || goto :regfail
reg add "HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter\Instances\DlpMinifilter - Top Instance" /v Altitude /t REG_SZ /d 370050 /f >>"%LOGFILE%" 2>&1 || goto :regfail
reg add "HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter\Instances\DlpMinifilter - Top Instance" /v Flags /t REG_DWORD /d 0 /f >>"%LOGFILE%" 2>&1 || goto :regfail

echo.
echo [6/6] Dang nap driver va xac minh trang thai kernel...
sc start DlpMinifilter >>"%LOGFILE%" 2>&1
fltmc load DlpMinifilter >>"%LOGFILE%" 2>&1
timeout /t 2 /nobreak >nul
fltmc filters | findstr /i /c:"DlpMinifilter" >nul
if errorlevel 1 (
    echo [LOI] Driver chua duoc nap vao kernel.
    echo Xem InstallDriver.log de biet ma loi cua sc, fltmc va Registry.
    >>"%LOGFILE%" echo ERROR: filter absent from fltmc filters after load attempt.
    fltmc filters >>"%LOGFILE%" 2>&1
    goto :fail
)
sc query DlpMinifilter | findstr /i /c:"STATE" | findstr /i /c:"RUNNING" >nul
if errorlevel 1 (
    echo [LOI] Filter co trong danh sach nhung service khong o trang thai RUNNING.
    >>"%LOGFILE%" echo ERROR: service is not RUNNING.
    sc query DlpMinifilter >>"%LOGFILE%" 2>&1
    goto :fail
)

echo.
echo [OK] Driver da duoc nap va xac nhan trong fltmc filters.
echo [OK] Altitude: 370050. Mo DlpGui.exe de kiem tra giao tiep.
>>"%LOGFILE%" echo SUCCESS: DlpMinifilter appears in fltmc filters.
echo.
pause
popd
exit /b 0

:regfail
echo [LOI] Ghi Registry that bai. Xem InstallDriver.log.
>>"%LOGFILE%" echo ERROR: registry configuration failed.
:fail
color 0C
echo.
echo Cai dat KHONG thanh cong. Nhat ky loi: "%LOGFILE%"
echo Neu loi ky so, kiem tra Test Mode, Secure Boot va Driver Signature Enforcement.
echo.
pause
popd
exit /b 1
