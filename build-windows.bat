@echo off
setlocal
echo === MANTIS Windows EXE Builder ===
python --version || (echo Python 3.12+ not found. Install from python.org && pause && exit /b 1)
python -m pip install --upgrade pip
python -m pip install -r requirements-windows.txt pyinstaller || (echo Failed to install dependencies && pause && exit /b 1)
python -m PyInstaller --clean --noconfirm mantis.spec || (echo PyInstaller build failed && pause && exit /b 1)
echo.
echo === SUCCESS! Built: dist\MANTIS.exe ===
dir dist\MANTIS.exe
pause
