#!/usr/bin/env bash
set -euo pipefail

PORT="${1:-8765}"
DIR="$(cd "$(dirname "$0")" && pwd)"
echo "Starting local zero-CDN Web Serial provisioner at http://127.0.0.1:${PORT}/"
echo "Open in Chrome / Edge / Brave (Web Serial requires localhost or HTTPS)."
if [[ ! -f "${DIR}/firmware/manifest.json" ]]; then
  echo ""
  echo "[NOTE] firmware/manifest.json is not present in this directory (raw git clones do not commit .bin binaries)."
  echo "       - Steps 2-4 (http://127.0.0.1:${PORT}/provision.html) work immediately on an already-flashed board."
  echo "       - For Step 1 browser flashing, use GitHub Pages, extract provisioner-offline-v*.zip from Releases,"
  echo "         or build merged binaries into web-provisioner/firmware/ first."
  echo ""
fi
cd "$DIR"
exec python3 -m http.server "$PORT" --bind 127.0.0.1
