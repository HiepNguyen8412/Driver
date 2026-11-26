@echo off
setlocal EnableExtensions
rem Legacy entry point delegates to the canonical VM-only Debug installer.
call "%~dp0InstallDriver-Debug.bat" %*
exit /b %errorlevel%
