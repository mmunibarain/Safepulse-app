@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo Pehle venv banayein aur requirements.txt install karein:
  echo   python -m venv .venv
  echo   .venv\Scripts\pip install -r requirements.txt
  exit /b 1
)

set "APP_PORT=%~1"
if not defined APP_PORT set "APP_PORT=8000"
".venv\Scripts\python.exe" -m uvicorn main:app --host 0.0.0.0 --port %APP_PORT%
endlocal
