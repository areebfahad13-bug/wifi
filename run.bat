@echo off
cd /d "%~dp0"
if not exist .venv python -m venv .venv || goto :fail
.venv\Scripts\python -m pip install -q -r requirements.txt || goto :fail
echo Open http://127.0.0.1:8000
.venv\Scripts\python -m backend.main
:fail
pause
