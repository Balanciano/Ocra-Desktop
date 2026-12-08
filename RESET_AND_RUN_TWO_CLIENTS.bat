@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\run_two_clients_windows.ps1" -Reset
exit /b %ERRORLEVEL%
