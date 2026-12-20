#!/usr/bin/env bash
# Builds and tests the .NET SDK. Needs a .NET 8 SDK on PATH (see README for the toolchain used).
set -euo pipefail
cd "$(dirname "$0")"
master="../../docs/lof/vectors.json"
mine="tests/LinearJeph.Lof.Tests/Resources/vectors.json"
if [ -f "$master" ] && ! cmp -s "$master" "$mine"; then
  echo "WARNING: $mine has drifted from docs/lof/vectors.json. Re-copy it." >&2
fi
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
dotnet test --nologo "$@"
