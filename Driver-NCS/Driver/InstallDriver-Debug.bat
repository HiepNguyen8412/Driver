@echo off
setlocal EnableExtensions
title Cai dat USB DLP Minifilter Driver (VM)
color 0A
pushd "%~dp0"
set "LOGFILE=%~dp0InstallDriver.log"
>"%LOGFILE%" echo InstallDriver started %DATE% %TIME%

rem One common installer for F1 (Read-Only), F2 (Execution) and F5 (Allowlist).
rem Explicit configuration only. Debug remains the default for VM prototypes.
set "BUILD_CONFIG=%~1"
if "%BUILD_CONFIG%"=="" set "BUILD_CONFIG=Debug"
if /i "%BUILD_CONFIG%"=="Debug" set "BUILD_CONFIG=Debug"
if /i "%BUILD_CONFIG%"=="Release" set "BUILD_CONFIG=Release"
if not "%BUILD_CONFIG%"=="Debug" if not "%BUILD_CONFIG%"=="Release" (
    echo [LOI] Cau hinh khong hop le: "%BUILD_CONFIG%". Chi ho tro Debug hoac Release.
    >>"%LOGFILE%" echo ERROR: Invalid build configuration.
    goto :fail
)
>>"%LOGFILE%" echo Build configuration: %BUILD_CONFIG%

echo =====================================================================
echo   CAI DAT DRIVER-NCS (F1 + F2 + F5) - %BUILD_CONFIG% x64
echo =====================================================================
echo [1/6] Kiem tra quyen, file Release/Debug, chu ky va Test Mode...

rem fltmc is a more relevant elevation check than 'net session' (Server service optional).
fltmc filters >nul 2>&1
if errorlevel 1 (
    echo [LOI] Can chay bang Run as administrator.
    >>"%LOGFILE%" echo ERROR: Not elevated.
    goto :fail
)

rem A previous V3.3 GUI would keep the port/client alive and win the mutex.
tasklist /FI "IMAGENAME eq DlpGui.exe" /NH | findstr /i /c:"DlpGui.exe" >nul
if not errorlevel 1 (
    echo [LOI] DlpGui.exe dang chay. Thoat GUI trong tray truoc khi cai driver.
    >>"%LOGFILE%" echo ERROR: DlpGui.exe is still running.
    goto :fail
)

rem Never silently fall back from a missing chosen configuration to another SYS.
set "DRV_DIR=%~dp0..\x64\%BUILD_CONFIG%\DlpMinifilter\"
rem Prefer the certificate distributed BESIDE the freshly signed SYS.
set "CERT_FILE=%DRV_DIR%DlpMinifilter.cer"
if not exist "%CERT_FILE%" set "CERT_FILE=%~dp0..\x64\%BUILD_CONFIG%\DlpMinifilter.cer"
set "VERIFY_SCRIPT=%~dp0..\tools\Verify-F5Vm.ps1"
set "TEST_MODE_SCRIPT=%~dp0..\tools\Test-F5TestMode.ps1"
set "BACKUP_DIR=%~dp0..\VM_Backups"
set "BACKUP_FILE=%BACKUP_DIR%\DlpMinifilter.sys.before-f5"
>>"%LOGFILE%" echo Driver source: "%DRV_DIR%"
if not exist "%DRV_DIR%DlpMinifilter.sys" (
    echo [LOI] Thieu SYS %BUILD_CONFIG% moi. Khong tu chon SYS cua build khac.
    >>"%LOGFILE%" echo ERROR: missing exact SYS "%DRV_DIR%DlpMinifilter.sys".
    goto :fail
)
if not exist "%VERIFY_SCRIPT%" (
    echo [LOI] Thieu tools\Verify-F5Vm.ps1.
    goto :fail
)
if not exist "%TEST_MODE_SCRIPT%" (
    echo [LOI] Thieu tools\Test-F5TestMode.ps1.
    goto :fail
)

rem Capture ALL preflight details, including PowerShell parser errors, in the
rem log. The console intentionally stays at six concise progress steps.
set "PREFLIGHT_DUMP=%~dp0InstallDriver.preflight.tmp"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%VERIFY_SCRIPT%" -Phase Preflight -Configuration "%BUILD_CONFIG%" >"%PREFLIGHT_DUMP%" 2>&1
set "PREFLIGHT_STATUS=%ERRORLEVEL%"
type "%PREFLIGHT_DUMP%" >>"%LOGFILE%"
del /q "%PREFLIGHT_DUMP%" >nul 2>&1
if not "%PREFLIGHT_STATUS%"=="0" (
    echo [LOI] Preflight %BUILD_CONFIG% that bai. Khong thay doi driver.
    >>"%LOGFILE%" echo ERROR: Preflight exit status %PREFLIGHT_STATUS%.
    goto :fail
)
rem Query the *running* Code Integrity policy (not localized BCDEdit text).
set "TESTMODE_DUMP=%~dp0InstallDriver.testmode.tmp"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%TEST_MODE_SCRIPT%" >"%TESTMODE_DUMP%" 2>&1
set "TESTMODE_STATUS=%ERRORLEVEL%"
type "%TESTMODE_DUMP%" >>"%LOGFILE%"
del /q "%TESTMODE_DUMP%" >nul 2>&1
if not "%TESTMODE_STATUS%"=="0" (
    echo [LOI] Chua xac minh duoc Test Signing dang hoat dong trong Kernel.
    echo       Xem InstallDriver.log, muc CodeIntegrityOptions va BCDEdit.
    >>"%LOGFILE%" echo ERROR: Runtime Test Signing verification failed, exit=%TESTMODE_STATUS%.
    goto :fail
)
echo       [OK] Kiem tra truoc cai dat dat.

echo [2/6] Nap chung chi test dung voi driver da ky...
if exist "%CERT_FILE%" (
    certutil -addstore -f Root "%CERT_FILE%" >>"%LOGFILE%" 2>&1
    if errorlevel 1 (
        echo [LOI] Khong nap duoc Root certificate; dung trien khai.
        goto :fail
    )
    certutil -addstore -f TrustedPublisher "%CERT_FILE%" >>"%LOGFILE%" 2>&1
    if errorlevel 1 (
        echo [LOI] Khong nap duoc TrustedPublisher certificate; dung trien khai.
        goto :fail
    )
) else (
    echo [LOI] Khong co .cer cua ban %BUILD_CONFIG% moi.
    >>"%LOGFILE%" echo ERROR: missing certificate "%CERT_FILE%".
    goto :fail
)

echo [3/6] Sao luu va go driver cu (neu co)...
rem Save the first installed SYS before attempting an unload/copy.
if exist "%windir%\System32\drivers\DlpMinifilter.sys" (
    if not exist "%BACKUP_DIR%" mkdir "%BACKUP_DIR%"
    if not exist "%BACKUP_FILE%" (
        copy /b /y "%windir%\System32\drivers\DlpMinifilter.sys" "%BACKUP_FILE%" >>"%LOGFILE%" 2>&1
        if errorlevel 1 (
            echo [LOI] Khong sao luu duoc SYS cu; dung trien khai.
            goto :fail
        )
    )
)
fltmc unload DlpMinifilter >>"%LOGFILE%" 2>&1
rem sc stop is intentionally NOT used: the filter forbids service-stop unload.
timeout /t 1 /nobreak >nul
fltmc filters | findstr /i /r /c:"^DlpMinifilter " >nul
if not errorlevel 1 (
    echo [LOI] Ban driver cu van con duoc nap; khong the dam bao thay bang ban moi.
    >>"%LOGFILE%" echo ERROR: old filter still loaded after unload attempt.
    goto :fail
)

echo [4/6] Chep SYS va doi chieu byte voi ban Release/Debug...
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

echo [5/6] Cai dat service va cau hinh altitude 370050...
sc query DlpMinifilter >nul 2>&1
if errorlevel 1 (
    sc create DlpMinifilter type= filesys binPath= "\SystemRoot\System32\drivers\DlpMinifilter.sys" start= auto error= normal depend= FltMgr group= "FSFilter Activity Monitor" displayname= "USB DLP Minifilter Driver" >>"%LOGFILE%" 2>&1
    if errorlevel 1 (
        echo [LOI] Khong tao duoc service DlpMinifilter. Xem InstallDriver.log.
        >>"%LOGFILE%" echo ERROR: sc create failed.
        goto :fail
    )
) else (
    sc config DlpMinifilter type= filesys start= auto binPath= "\SystemRoot\System32\drivers\DlpMinifilter.sys" group= "FSFilter Activity Monitor" depend= FltMgr displayname= "USB DLP Minifilter Driver" >>"%LOGFILE%" 2>&1
    if errorlevel 1 (
        echo [LOI] Khong cap nhat duoc service DlpMinifilter. Xem InstallDriver.log.
        >>"%LOGFILE%" echo ERROR: sc config failed.
        goto :fail
    )
)

reg add "HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter" /v SupportedFeatures /t REG_DWORD /d 3 /f >>"%LOGFILE%" 2>&1 || goto :regfail
reg add "HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\DlpMinifilter.sys" /f >>"%LOGFILE%" 2>&1 || goto :regfail
reg add "HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter\Instances" /v DefaultInstance /t REG_SZ /d "DlpMinifilter - Top Instance" /f >>"%LOGFILE%" 2>&1 || goto :regfail
reg add "HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter\Instances\DlpMinifilter - Top Instance" /v Altitude /t REG_SZ /d 370050 /f >>"%LOGFILE%" 2>&1 || goto :regfail
reg add "HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter\Instances\DlpMinifilter - Top Instance" /v Flags /t REG_DWORD /d 0 /f >>"%LOGFILE%" 2>&1 || goto :regfail

echo [6/6] Nap driver va kiem tra service, F2/F5 IPC...
sc start DlpMinifilter >>"%LOGFILE%" 2>&1
fltmc load DlpMinifilter >>"%LOGFILE%" 2>&1
timeout /t 2 /nobreak >nul
fltmc filters | findstr /i /r /c:"^DlpMinifilter " >nul
if errorlevel 1 (
    echo [LOI] Driver chua duoc nap vao kernel.
    echo Xem InstallDriver.log de biet ma loi cua sc, fltmc va Registry.
    >>"%LOGFILE%" echo ERROR: filter absent from fltmc filters after load attempt.
    fltmc filters >>"%LOGFILE%" 2>&1
    goto :fail
)
sc query DlpMinifilter | findstr /i /c:"STATE" | findstr /r /c:": *4 " >nul
if errorlevel 1 (
    echo [LOI] Filter co trong danh sach nhung service khong o trang thai RUNNING.
    >>"%LOGFILE%" echo ERROR: service is not RUNNING.
    sc query DlpMinifilter >>"%LOGFILE%" 2>&1
    goto :fail
)

>>"%LOGFILE%" echo Filter found in fltmc; verifying installed SYS and F2/F5 IPC.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%VERIFY_SCRIPT%" -Phase PostInstall -Configuration "%BUILD_CONFIG%" >>"%LOGFILE%" 2>&1
if errorlevel 1 (
    echo [LOI] Driver da nap nhung hau kiem tra that bai. Xem InstallDriver.log.
    >>"%LOGFILE%" echo ERROR: post-install binary/service/F2/F5 IPC verification failed.
    goto :fail
)
echo.
echo [THANH CONG] Da cai va nap Driver-NCS dung ban %BUILD_CONFIG%.
if /i "%BUILD_CONFIG%"=="Debug" (
    echo [OK] Mo GUI moi tai: "%~dp0..\x64\Debug\DlpGui.exe"
) else (
    echo [OK] Mo GUI moi tai: "%~dp0..\x64\Release\DlpMinifilter\DlpGui.exe"
)
>>"%LOGFILE%" echo SUCCESS: installed SYS, running service and F2/F5 IPC verified. F1/F2/F5 enforcement untested.
echo Chi tiet: "%LOGFILE%"
pause
popd
exit /b 0

:regfail
echo [LOI] Ghi Registry that bai. Xem InstallDriver.log.
>>"%LOGFILE%" echo ERROR: registry configuration failed.
:fail
color 0C
echo.
echo [THAT BAI] Chua cai xong. Xem ly do chi tiet trong:
echo "%LOGFILE%"
echo.
pause
popd
exit /b 1
