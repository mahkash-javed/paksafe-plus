@echo off
REM PakSafe+ launcher (Windows)
REM Opens the app in your browser. If Python is installed, it starts a
REM small local server first (needed for camera, share target and SHA-256).
REM If Python is missing, it opens index.html directly instead.

cd /d "%~dp0"
echo ==================================================
echo  PakSafe+  -  Smarter Detection. Safer Decisions.
echo ==================================================
echo.

where python >nul 2>nul
if %errorlevel% neq 0 (
  echo Python is not installed on this computer, so the app will open
  echo directly from the file. That works, but the camera, Share to
  echo PakSafe and file hashing need a local server instead.
  echo.
  echo Opening index.html in your default browser...
  start "" "index.html"
  echo.
  echo Done. If the browser did not open, double-click index.html yourself.
  pause
  exit /b 0
)

echo Starting a local server at http://localhost:8000 ...
echo The app will open in your browser in a few seconds.
echo If it does not open by itself, type this in your browser:
echo http://localhost:8000/index.html
echo.
echo Keep this window open while you use the app.
echo Press Ctrl+C here to stop the server when you are done.
echo.
start "" /b powershell -Command "Start-Sleep -Seconds 2; Start-Process 'http://localhost:8000/index.html'" 2>nul
python -m http.server 8000
pause
