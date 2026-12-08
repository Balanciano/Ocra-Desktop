#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VCPKG_ROOT="${VCPKG_ROOT:-$ROOT/.deps/vcpkg}"
BUILD="$ROOT/build/backend-linux"
RUNTIME="$ROOT/backend-runtime"
JOBS="${BUILD_JOBS:-$(nproc)}"
if [[ ! -d "$VCPKG_ROOT" ]]; then mkdir -p "$(dirname "$VCPKG_ROOT")"; git clone https://github.com/microsoft/vcpkg.git "$VCPKG_ROOT"; fi
git -C "$VCPKG_ROOT" checkout e99d87dcf02926bfd629560e11e156329d5720c1
if [[ ! -x "$VCPKG_ROOT/vcpkg" ]]; then "$VCPKG_ROOT/bootstrap-vcpkg.sh" -disableMetrics; fi
mkdir -p "$BUILD"
rm -rf "$RUNTIME"
cmake -S "$ROOT/backend" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release -DCMAKE_TOOLCHAIN_FILE="$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" -DVCPKG_INSTALLED_DIR="$ROOT/.deps/vcpkg_installed" -DBUILD_TESTING=ON
cmake --build "$BUILD" --parallel "$JOBS"
ctest --test-dir "$BUILD" --output-on-failure
mkdir -p "$RUNTIME"
cp "$BUILD/OcraBackend" "$BUILD/OcraVault" "$RUNTIME/"
find "$ROOT/.deps/vcpkg_installed" -path '*/lib/*.so*' -type f -exec cp -L {} "$RUNTIME/" \;
cd "$ROOT"
npm ci --no-audit --no-fund
npm run check
npm run build:ui
npm run dist:linux
