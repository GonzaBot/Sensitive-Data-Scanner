@echo off
:: ─────────────────────────────────────────────────────────────
:: SensitiveDataScanner — Windows Setup (Versión Corregida)
:: Crea venv, actualiza pip correctamente y ejecuta el scanner
:: ─────────────────────────────────────────────────────────────

setlocal enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
set "VENV_DIR=%SCRIPT_DIR%venv"
set "SCANNER=%SCRIPT_DIR%scanner.py"

echo.
echo   ╔══════════════════════════════════════╗
echo   ║   SensitiveDataScanner — Setup       ║
echo   ╚══════════════════════════════════════╝
echo.

:: ── Check Python ─────────────────────────────────────────────
where python >nul 2>&1
if errorlevel 1 (
    echo [!] Python not found. Download from https://python.org
    pause
    exit /b 1
)

for /f "tokens=*" %%v in ('python --version 2^>^&1') do set PYVER=%%v
echo [*] %PYVER% detected

:: ── Create venv if needed ────────────────────────────────────
if not exist "%VENV_DIR%" (
    echo [*] Creating virtual environment...
    python -m venv "%VENV_DIR%"
    if errorlevel 1 (
        echo [!] Failed to create venv. Try: pip install virtualenv
        pause
        exit /b 1
    )

    echo [*] Installing/Upgrading dependencies...
    
    :: Actualización correcta de pip (esta era la línea que fallaba)
    "%VENV_DIR%\Scripts\python.exe" -m pip install --quiet --upgrade pip --no-warn-script-location
    
    :: Instalamos las dependencias recomendadas
    "%VENV_DIR%\Scripts\python.exe" -m pip install --quiet --upgrade setuptools wheel --no-warn-script-location
    "%VENV_DIR%\Scripts\python.exe" -m pip install rich --no-warn-script-location

    if errorlevel 1 (
        echo [!] pip install failed. Check your internet connection.
        pause
        exit /b 1
    )
    echo [OK] Dependencies installed successfully.
) else (
    echo [OK] Virtual environment already exists.
)

:: ── Check scanner exists ─────────────────────────────────────
if not exist "%SCANNER%" (
    echo [!] scanner.py not found in %SCRIPT_DIR%
    pause
    exit /b 1
)

:: ── Create reports dir ───────────────────────────────────────
if not exist "%SCRIPT_DIR%reports" mkdir "%SCRIPT_DIR%reports"

echo.
echo   ┌─────────────────────────────────────┐
echo   │  Setup complete. Running scanner... │
echo   └─────────────────────────────────────┘
echo.

:: ── Ask for target ───────────────────────────────────────────
set /p TARGET="  [?] Target directory or file to scan (default: .): "
if "%TARGET%"=="" set TARGET=.

set /p GIT_HIST="  [?] Scan Git history? (y/n): "
set /p EXPORT_FMT="  [?] Export report? (json/csv/html/all/n): "

:: Construir comando
set CMD="%VENV_DIR%\Scripts\python.exe" "%SCANNER%" "%TARGET%"

if /i "%GIT_HIST%"=="y" (
    set CMD=%CMD% --git-history
)

if /i not "%EXPORT_FMT%"=="n" (
    if not "%EXPORT_FMT%"=="" (
        set CMD=%CMD% --export %EXPORT_FMT%
    )
)

echo.
echo Running: %CMD%
echo.

%CMD%

echo.
pause