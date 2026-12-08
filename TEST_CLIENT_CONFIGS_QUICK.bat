@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\test_client_matrix_windows.ps1" -Quick
exit /b %ERRORLEVEL%
