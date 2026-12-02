#!/bin/bash
# PakSafe+ launcher (Linux / Mac)
# Starts a small local server (needed for camera, share target and SHA-256)
# and opens the app in your default browser.
cd "$(dirname "$0")"

echo "=================================================="
echo " PakSafe+  -  Smarter Detection. Safer Decisions."
echo "=================================================="
echo

if ! command -v python3 >/dev/null 2>&1; then
  echo "Python3 is not installed, so the app will open directly from the file."
  echo "That works, but the camera, Share to PakSafe and file hashing need"
  echo "a local server instead. Install Python3 to get the full app."
  echo
  if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "index.html"
  elif command -v open >/dev/null 2>&1; then
    open "index.html"
  else
    echo "Open index.html in your browser yourself."
  fi
  exit 0
fi

echo "Starting a local server at http://localhost:8000 ..."
echo "If the app does not open by itself, type this in your browser:"
echo "http://localhost:8000/index.html"
echo "Keep this window open while you use the app."
echo "Press Ctrl+C here to stop the server when you are done."
echo

# Stop the server as well when this script is interrupted or exits.
trap 'kill $SERVER_PID 2>/dev/null; exit 0' INT TERM EXIT
python3 -m http.server 8000 >/dev/null 2>&1 &
SERVER_PID=$!
sleep 1
if command -v xdg-open >/dev/null 2>&1; then
  xdg-open "http://localhost:8000/index.html" >/dev/null 2>&1
elif command -v open >/dev/null 2>&1; then
  open "http://localhost:8000/index.html" >/dev/null 2>&1
fi
wait $SERVER_PID
