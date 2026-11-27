@echo off
setlocal
cd /d "%~dp0"

if exist ".venv\Scripts\python.exe" goto install
echo Creating virtual environment in .venv ...
py -3 -m venv .venv 2>nul
if not exist ".venv\Scripts\python.exe" python -m venv .venv
if not exist ".venv\Scripts\python.exe" (
    echo Could not create .venv. Install Python 3.9 or newer and try again.
    goto fail
)

:install
echo Checking requirements ...
".venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
    echo Could not install the requirements. Check your internet connection.
    goto fail
)

if not exist ".env" if exist ".env.example" (
    copy ".env.example" ".env" >nul
    echo Created .env - add your logins to it, or type them in the window.
)

echo Starting DNS list manager ...
".venv\Scripts\python.exe" app.py
if errorlevel 1 goto fail
exit /b 0

:fail
echo.
pause
exit /b 1
