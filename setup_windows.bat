@echo off
REM ============================================================
REM  Phishing Hook - one-time setup (Windows)
REM  Creates a virtual environment and installs the libraries.
REM ============================================================
cd /d "%~dp0"
python --version || (echo Python is not installed or not on PATH. Install from https://www.python.org/downloads/ & pause & exit /b 1)
python -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
echo.
echo Setup complete. Double-click run_app.bat to start the demo.
pause
