@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\repackage_windows.ps1" -Launch
set "OcraExit=%errorlevel%"
if not "%OcraExit%"=="0" pause
exit /b %OcraExit%
