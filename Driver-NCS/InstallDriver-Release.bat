@echo off
rem Explicit x64 Release VM installation using the complete current source tree.
call "%~dp0InstallDriver.bat" Release
exit /b %errorlevel%
