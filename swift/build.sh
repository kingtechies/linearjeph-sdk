#!/usr/bin/env bash
# Builds and tests the Swift package. Needs a Swift 5.9+ toolchain on PATH (see README for the one used).
set -euo pipefail
cd "$(dirname "$0")"
master="../../docs/lof/vectors.json"
mine="Tests/LinearJephLofTests/Resources/vectors.json"
if [ -f "$master" ] && ! cmp -s "$master" "$mine"; then
  echo "WARNING: $mine has drifted from docs/lof/vectors.json. Re-copy it." >&2
fi
swift test "$@"
