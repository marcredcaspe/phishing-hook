@echo off
REM Starts the Phishing Hook web app at http://127.0.0.1:5000
cd /d "%~dp0"
if exist .venv\Scripts\activate.bat call .venv\Scripts\activate.bat
python app\app.py --open
pause
