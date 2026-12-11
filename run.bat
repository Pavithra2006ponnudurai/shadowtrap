@echo off
setlocal
cd /d "%~dp0"
title SHADOWTRAP 2.0

echo.
echo  SHADOWTRAP 2.0 - local setup and launch
echo  ---------------------------------------

rem 1. Find Python (prefers the "python" command, falls back to the "py" launcher)
set "PY="
where python >nul 2>nul && set "PY=python"
if not defined PY (
    where py >nul 2>nul && set "PY=py -3"
)
if not defined PY (
    echo [ERROR] Python 3.9 or newer was not found.
    echo         Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
    pause
    exit /b 1
)
%PY% --version

rem 2. Create the virtual environment once
if not exist ".venv\Scripts\python.exe" (
    echo Creating virtual environment...
    %PY% -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Could not create the virtual environment.
        pause
        exit /b 1
    )
)

rem 3. Install dependencies
echo Installing dependencies...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements.txt
if errorlevel 1 (
    echo [ERROR] Dependency installation failed. Check your internet connection and try again.
    pause
    exit /b 1
)

rem 4. Start the application
echo.
echo  Starting SHADOWTRAP 2.0
echo  Local URL:  http://127.0.0.1:5000
echo  Listening on this computer only. Press Ctrl+C to stop.
echo.
".venv\Scripts\python.exe" app.py
echo.
echo SHADOWTRAP stopped.
pause
