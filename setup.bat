@echo off
setlocal
cd /d "%~dp0"

where uv >nul 2>nul
if errorlevel 1 (
    echo uv was not found on PATH.
    echo Install uv from https://docs.astral.sh/uv/ and run this file again.
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo Creating Python 3.12 virtual environment...
    uv venv --python 3.12 .venv
    if errorlevel 1 (
        echo Failed to create the virtual environment.
        pause
        exit /b 1
    )
)

echo Installing PQSeal and development dependencies...
uv pip install --python ".venv\Scripts\python.exe" -e ".[dev]"
if errorlevel 1 (
    echo Installation failed.
    pause
    exit /b 1
)

echo.
echo Setup complete. Double-click "PQSeal Menu.bat" to start.
pause
