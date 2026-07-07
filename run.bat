@echo off
REM DRYDOCK - Windows launcher. Binds to localhost only.
cd /d "%~dp0"
python -m pip install -r requirements.txt --quiet
python app.py
pause
