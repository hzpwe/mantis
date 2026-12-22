@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [MANTIS] Creating local virtual environment...
    where py >nul 2>nul
    if %errorlevel%==0 (
        py -3 -m venv .venv
    ) else (
        python -m venv .venv
    )
    if errorlevel 1 (
        echo [MANTIS] Error: Python 3.10+ is required. Install from https://www.python.org/downloads/
        pause
        exit /b 1
    )
)

echo [MANTIS] Ensuring dependencies are installed from source...
".venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check -e .
if errorlevel 1 (
    echo [MANTIS] Failed to install dependencies.
    pause
    exit /b 1
)

echo [MANTIS] Launching MANTIS locally on 127.0.0.1...
".venv\Scripts\mantis.exe" %*
