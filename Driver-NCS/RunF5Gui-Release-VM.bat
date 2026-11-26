@echo off
setlocal EnableExtensions
rem Open the exact Release GUI only after the Kernel F5 handshake passes.
call "%~dp0RunF5Gui-VM.bat" Release
exit /b %errorlevel%
