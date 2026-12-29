@echo off
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
  set "PY=python"
) else (
  set "PY=py -3"
)
%PY% --version
if errorlevel 1 (
  echo Install Python 3.10 or later from python.org, then run this file again.
  pause
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
  %PY% -m venv .venv
  if errorlevel 1 goto failed
)
".venv\Scripts\python.exe" -c "import sklearn" >nul 2>nul
if errorlevel 1 (
  echo Installing the optional machine-learning package...
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt
  if errorlevel 1 echo Installation failed. Basic diagnostics will still run without the AI model.
)
".venv\Scripts\python.exe" linktriage.py
pause
exit /b
:failed
echo Could not create a Python environment.
pause
exit /b 1
