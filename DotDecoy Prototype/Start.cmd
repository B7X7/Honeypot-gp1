@echo off
rem Starts the dashboard (http://127.0.0.1:8000), OpenCanary and the collector.
cd /d "%~dp0"
set "PY="
rem 1) this folder's own environment (made by Setup.cmd)
if exist ".venv\Scripts\python.exe" set "PY=%CD%\.venv\Scripts\python.exe"
rem 2) otherwise the development copy's environment, if this PC has it
if not defined PY if exist "%USERPROFILE%\dev\dotdecoy-live\.venv\Scripts\python.exe" (
  set "PY=%USERPROFILE%\dev\dotdecoy-live\.venv\Scripts\python.exe"
  echo Note: using the development environment. Run Setup.cmd once to give this folder its own.
)
if not defined PY (
  echo No Python environment found. Run Setup.cmd once, then Start.cmd again.
  pause
  exit /b 1
)
echo Open http://127.0.0.1:8000 after startup. Press Ctrl+C to stop.
"%PY%" -B launch.py
if errorlevel 1 pause
