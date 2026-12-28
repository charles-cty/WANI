#!/usr/bin/env bash
# Build the shared x64 Wine/WANI SDK with LLVM on Linux or WSL.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
mkdir -p "${1:?Specify the SDK output directory}"
sdk=$(cd "$1" && pwd)
bash "$root/scripts/prepare-wine.sh" "$sdk/generated" --win64
python3 "$root/sdk/build-native.py" --output "$sdk"
