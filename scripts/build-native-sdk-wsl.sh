#!/usr/bin/env bash
# Build on the WSL filesystem, then copy the complete package to Windows.
set -euo pipefail
export PATH="$HOME/.local/bin:$PATH"
source_dir=${1:?Specify the source directory}
output_dir=${2:?Specify the output directory}
wine_dir=${3:?Specify the pinned Wine checkout}
work=$(mktemp -d -t wani-native-sdk.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/source/src/worker" "$work/source/src/common" "$work/sdk"
for directory in guest sdk scripts patches; do
    cp -a -- "$source_dir/$directory" "$work/source/$directory"
done
cp -a -- "$source_dir/src/common/." "$work/source/src/common/"
cp -- "$source_dir/src/worker/services.inc" "$work/source/src/worker/"
WANI_WINE="$wine_dir" bash "$work/source/scripts/build-native-sdk.sh" "$work/sdk"
mkdir -p -- "$output_dir"
for name in wine generated licenses; do
    cp -a -- "$work/sdk/$name" "$output_dir/"
done
for name in native-capabilities.json native-exports.c native-public.txt native-symbols.txt native-assembly.txt win32.obj wani-win32.def; do
    rm -f -- "$output_dir/$name"
done
for name in native-pal.def native-bindings.inc native-abi.h native-identity.txt; do
    cp -- "$work/sdk/$name" "$output_dir/"
done
