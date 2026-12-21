@echo off
setlocal
rem Usage: build-windows.bat [--no-pause]   (or set MANTIS_NO_PAUSE=1)
set "MANTIS_PAUSE=pause"
if /I "%~1"=="--no-pause" set "MANTIS_PAUSE=rem"
if "%MANTIS_NO_PAUSE%"=="1" set "MANTIS_PAUSE=rem"
echo === MANTIS Windows EXE Builder ===
python --version || (echo Python 3.12+ not found. Install from python.org && %MANTIS_PAUSE% && exit /b 1)
python -m pip install --upgrade pip
python -m pip install -r requirements-windows.txt pyinstaller || (echo Failed to install dependencies && %MANTIS_PAUSE% && exit /b 1)
python -m PyInstaller --clean --noconfirm mantis.spec || (echo PyInstaller build failed && %MANTIS_PAUSE% && exit /b 1)
echo.
echo === SUCCESS! Built: dist\MANTIS.exe ===
dir dist\MANTIS.exe
%MANTIS_PAUSE%
endlocal
