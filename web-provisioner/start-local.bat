@echo off
set PORT=%1
if "%PORT%"=="" set PORT=8765
echo Starting local zero-CDN Web Serial provisioner at http://127.0.0.1:%PORT%/
echo Open in Chrome or Edge.
if not exist "%~dp0firmware\manifest.json" (
  echo.
  echo [NOTE] firmware\manifest.json not found ^(raw git clones do not commit .bin binaries^).
  echo        Steps 2-4 ^(provision.html^) work immediately; for Step 1 flashing use GitHub Pages or the offline Release ZIP.
  echo.
)
cd /d "%~dp0"
python -m http.server %PORT% --bind 127.0.0.1
