@echo off
setlocal
title Chan doan va cai dat USB DLP Minifilter

if not exist "%~dp0InstallDriver.bat" (
    echo [LOI] Khong tim thay InstallDriver.bat trong thu muc nay.
    pause
    exit /b 1
)

echo Trinh chan doan se chay cung luong cai dat chinh va ghi log vao InstallDriver.log.
echo Hay chay file nay bang quyen Administrator.
echo.
call "%~dp0InstallDriver.bat"
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" echo [LOI] Cai dat that bai. Xem InstallDriver.log.
exit /b %RESULT%
