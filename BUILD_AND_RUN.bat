@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\launch_windows.ps1" -Rebuild
set "OcraExit=%errorlevel%"
if not "%OcraExit%"=="0" pause
exit /b %OcraExit%
