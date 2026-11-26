@echo off
setlocal EnableExtensions
rem Generated Release entry point: never use a stale V3.3 installer.
rem A VM prototype must be installed from the entire source tree.
set "PROJECT_ROOT=%~dp0..\..\..\"
if not exist "%PROJECT_ROOT%InstallDriver-Release.bat" (
    echo [LOI] Khong tim thay source goc: "%PROJECT_ROOT%InstallDriver-Release.bat".
    echo       Copy nguyen cay Driver-NCS vao VM; khong chay folder Release rieng le.
    pause
    exit /b 1
)
call "%PROJECT_ROOT%InstallDriver-Release.bat"
exit /b %errorlevel%
