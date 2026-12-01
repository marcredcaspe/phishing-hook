@echo off
REM Re-runs the full pipeline: download data -> threat analysis -> train & evaluate (about 15-25 min)
cd /d "%~dp0"
if exist .venv\Scripts\activate.bat call .venv\Scripts\activate.bat
python -m src.threat_analysis
python -m src.train
pause
