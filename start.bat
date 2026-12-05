@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1"
if errorlevel 1 (
  echo.
  echo CRUPA startup failed. Read the error above, fix the reported issue, and run start.bat again.
  pause
  exit /b 1
)
endlocal
