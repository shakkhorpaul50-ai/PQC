@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Creating Python 3.10 virtual environment...
    python -m venv --python 3.10 .venv
    if errorlevel 1 (
        echo Failed to create the virtual environment.
        pause
        exit /b 1
    )
)

echo Installing PQSeal and development dependencies...
call .venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
if errorlevel 1 (
    echo Installation failed.
    pause
    exit /b 1
)

echo.
echo Setup complete. Double-click "PQSeal Menu.bat" to start.
pause