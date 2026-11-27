@echo off
setlocal EnableExtensions
call "%~dp0Driver\UninstallDriver.bat"
exit /b %errorlevel%
