#!/usr/bin/env bash
# Build the x64 Wine PE runtime and WANI NT adapter on Linux or WSL.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
mkdir -p "${1:?Specify the SDK output directory}"
sdk=$(cd "$1" && pwd)
bash "$root/scripts/prepare-wine.sh" "$sdk/generated" --win64 --native
python3 "$root/sdk/build-native.py" --output "$sdk" --wine "${WANI_WINE:-$root/third_party/wine}"
