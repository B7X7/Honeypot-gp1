@echo off
rem One-time setup: creates .venv in this folder and installs DotDecoy's packages.
rem Needs Python 3.12 from python.org and an internet connection.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  echo .venv already exists. Nothing to do. Run Start.cmd.
  pause
  exit /b 0
)
set "BASE=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not exist "%BASE%" (
  echo Python 3.12 was not found at %BASE%
  echo Install it from python.org ^(or: winget install Python.Python.3.12^), then run Setup.cmd again.
  pause
  exit /b 1
)
echo Creating .venv ...
"%BASE%" -m venv .venv || goto failed
".venv\Scripts\python.exe" -m pip install fastapi uvicorn opencanary==0.9.10 || goto failed
rem OpenCanary pins passlib 1.7.1, which crashes on Python 3.8+ (time.clock). The pip warning is expected.
".venv\Scripts\python.exe" -m pip install passlib==1.7.4 || goto failed
echo.
echo Setup finished. Run Start.cmd.
pause
exit /b 0
:failed
echo Setup failed. Read the messages above.
pause
exit /b 1
