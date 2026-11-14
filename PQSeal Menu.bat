@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo The virtual environment is missing.
    echo Run setup.bat first.
    pause
    exit /b 1
)

".venv\Scripts\python.exe" -m pqseal menu
if errorlevel 1 pause
