#!/bin/sh
# Builds the browser instrument in site/: compiles the real engine
# (cmd/cell-wasm, which wraps internal/proxy, scanner and trace) to
# WebAssembly and copies Go's matching wasm_exec.js loader next to it.
# Everything else in site/ is static and needs no build step.
#
# Usage: scripts/build-site.sh
# Serve:  python3 -m http.server -d site 8080   (wasm needs http, not file://)
set -eu
cd "$(dirname "$0")/.."
GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false -ldflags="-s -w" -o site/engine/cell.wasm ./cmd/cell-wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" site/engine/wasm_exec.js
ls -l site/engine/cell.wasm | awk '{print "site/engine/cell.wasm", $5, "bytes"}'
