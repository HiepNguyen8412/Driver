@echo off
setlocal EnableExtensions
rem VM prototype: Debug default; Release only when explicitly requested.
rem Never silently fall back to a stale binary from another configuration.
set "BUILD_CONFIG=%~1"
if "%BUILD_CONFIG%"=="" set "BUILD_CONFIG=Debug"
call "%~dp0Driver\InstallDriver-Debug.bat" "%BUILD_CONFIG%"
exit /b %errorlevel%
