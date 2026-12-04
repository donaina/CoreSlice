#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -x "./coreslice" ] || [ "main.go" -nt "./coreslice" ]; then
  echo "Building CoreSlice native macOS binary..."
  go build -o coreslice .
fi
exec ./coreslice -open "$@"
