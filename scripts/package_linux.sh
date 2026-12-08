#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(node -p "require('$ROOT/package.json').version")"
ELECTRON_DIST="$ROOT/node_modules/electron/dist"
UI_DIST="$ROOT/dist-ui"
BACKEND_RUNTIME="$ROOT/backend-runtime"
RELEASE_DIR="$ROOT/release"
APP_OUT="$RELEASE_DIR/linux-unpacked"
APP_DIR="$APP_OUT/resources/app"
BACKEND_OUT="$APP_OUT/resources/backend"
ARTIFACT="$RELEASE_DIR/Ocra-Linux-x64-$VERSION.zip"
RUNTIME_NODE_MODULES=(openpgp ws socks-proxy-agent agent-base debug ms socks ip-address smart-buffer)
for required in "$ELECTRON_DIST/electron" "$ELECTRON_DIST/resources/default_app.asar" "$UI_DIST/index.html" "$BACKEND_RUNTIME/OcraBackend" "$BACKEND_RUNTIME/OcraVault" "$ROOT/electron/main.mjs" "$ROOT/electron/preload.cjs" "$ROOT/relay/mediaRelayServer.mjs"; do
  [[ -e "$required" ]] || { echo "Required packaging input was not found: $required" >&2; exit 1; }
done
for module in "${RUNTIME_NODE_MODULES[@]}"; do
  [[ -f "$ROOT/node_modules/$module/package.json" ]] || { echo "Required runtime module was not found: $module" >&2; exit 1; }
done
rm -rf "$APP_OUT" "$ARTIFACT"
mkdir -p "$APP_OUT"
cp -a "$ELECTRON_DIST/." "$APP_OUT/"
mv "$APP_OUT/electron" "$APP_OUT/Ocra"
rm -f "$APP_OUT/resources/default_app.asar"
mkdir -p "$APP_DIR" "$BACKEND_OUT"
cp -a "$ROOT/electron" "$APP_DIR/"
cp -a "$ROOT/relay" "$APP_DIR/"
cp -a "$UI_DIST" "$APP_DIR/"
mkdir -p "$APP_DIR/build"
cp "$ROOT/build/icon.png" "$ROOT/build/icon.ico" "$ROOT/build/startup.html" "$APP_DIR/build/"
cp "$ROOT/package.json" "$APP_DIR/"
mkdir -p "$APP_DIR/node_modules"
for module in "${RUNTIME_NODE_MODULES[@]}"; do
  cp -a "$ROOT/node_modules/$module" "$APP_DIR/node_modules/"
done
cp -a "$BACKEND_RUNTIME/." "$BACKEND_OUT/"
cp "$ROOT/LICENSE" "$APP_OUT/LICENSE-Ocra.txt"
printf '%s\n' "$VERSION" > "$APP_OUT/Ocra-version.txt"
chmod +x "$APP_OUT/Ocra" "$BACKEND_OUT/OcraBackend" "$BACKEND_OUT/OcraVault"
cd "$RELEASE_DIR"
python3 - "$APP_OUT" "$ARTIFACT" <<'PY'
import os
import sys
import zipfile
from pathlib import Path
source = Path(sys.argv[1])
artifact = Path(sys.argv[2])
with zipfile.ZipFile(artifact, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for path in sorted(source.rglob('*')):
        if path.is_file():
            info = zipfile.ZipInfo.from_file(path, path.relative_to(source))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
print(f'Packaged Linux ZIP: {artifact}')
PY
