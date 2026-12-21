@echo off
setlocal
echo ============================================================
echo   MANTIS — Tauri v2 Native Desktop Build (Windows)
echo ============================================================

where cargo >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Rust/Cargo not found. Install from https://rustup.rs/ first.
  exit /b 1
)

echo [1/3] Building MANTIS Python backend sidecar (PyInstaller)...
call build-windows.bat
if errorlevel 1 (
  echo [ERROR] Backend build failed.
  exit /b 1
)

if exist dist\MANTIS.exe (
  copy /Y dist\MANTIS.exe src-tauri\mantis-backend.exe >nul
)

echo [2/3] Checking Tauri CLI...
cargo tauri --version >nul 2>nul
if errorlevel 1 (
  echo Installing tauri-cli v2...
  cargo install tauri-cli --version "^2" --locked
)

echo [3/3] Building native Tauri v2 Windows installer (.exe / .msi)...
cd src-tauri
cargo tauri build
if errorlevel 1 (
  echo [ERROR] Tauri build failed.
  exit /b 1
)

echo.
echo [OK] Native MANTIS installers are ready in:
echo      src-tauri\target\release\bundle\
endlocal
