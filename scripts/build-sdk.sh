#!/usr/bin/env bash
set -euo pipefail

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
address_bits=${1:-64}
case "$address_bits" in 32|64) ;; *) printf 'Expected address width 32 or 64.\n' >&2; exit 1 ;; esac
output_dir=${2:-${XDG_DATA_HOME:-$HOME/.local/share}/wani/sdk$address_bits}
mkdir -p -- "$output_dir"
output_dir=$(cd -- "$output_dir" && pwd)
generated_dir="$output_dir/generated"
wine_dir="$source_dir/third_party/wine"
expected_wine=$(git -C "$source_dir" rev-parse HEAD:third_party/wine)
test "$(git -C "$wine_dir" rev-parse HEAD)" = "$expected_wine"
mkdir -p -- "$generated_dir" "$output_dir/lib" "$output_dir/objects"
git -C "$wine_dir" archive --format=tar HEAD -- include \
    dlls/kernelbase/file.c dlls/kernelbase/volume.c dlls/kernelbase/memory.c \
    dlls/kernelbase/process.c dlls/kernelbase/sync.c dlls/kernelbase/kernelbase.h \
    dlls/bcryptprimitives/main.c | tar -xf - -C "$generated_dir"
for patch in "$source_dir"/patches/wine/*.patch; do
    git -C "$generated_dir" --git-dir="$generated_dir/.git" apply --no-index "$patch"
done
for name in wtypesbase wtypes unknwn objidlbase objidl shtypes propidl oaidl; do
    widl --win32 --nostdinc -I "$generated_dir/include" -h \
        -o "$generated_dir/include/$name.h" "$generated_dir/include/$name.idl"
done

target="wasm$address_bits-freestanding"
if [[ $address_bits == 32 ]]; then target=wasm32-wasi; fi
flags=(-target "$target" -O2 -ffreestanding -matomics -mbulk-memory \
    -fshort-wchar -D_WIN32 -DWIN32_LEAN_AND_MEAN -DWINE_NO_DEBUG_MSGS -DWINE_NO_TRACE_MSGS \
    -DCOM_NO_WINDOWS_H -ffunction-sections -fdata-sections \
    -I "$generated_dir/include" -I "$source_dir/guest" -I "$source_dir/src")
if [[ $address_bits == 64 ]]; then
    flags+=(-nostdlibinc -D_WIN64 -D_NO_CRT_STDIO_INLINE -isystem "$generated_dir/include/msvcrt")
fi
objects=()
for name in file volume memory process sync; do
    object="$output_dir/objects/wine-$name.o"
    zig cc "${flags[@]}" -D__WINESRC__ -include "$source_dir/guest/wine-platform.h" \
        -c "$generated_dir/dlls/kernelbase/$name.c" -o "$object"
    objects+=("$object")
done
object="$output_dir/objects/wine-bcryptprimitives.o"
zig cc "${flags[@]}" -D__WINESRC__ -include "$source_dir/guest/wine-platform.h" \
    -c "$generated_dir/dlls/bcryptprimitives/main.c" -o "$object"
objects+=("$object")
for name in nt start entry error memory process thread file-policy pe; do
    object="$output_dir/objects/$name.o"
    internal=()
    if [[ $name == nt || $name == process ]]; then internal+=(-D__WINESRC__); fi
    zig cc "${flags[@]}" "${internal[@]}" -c "$source_dir/guest/$name.c" -o "$object"
    objects+=("$object")
done
zig ar rcs "$output_dir/lib/wani-win32.a" "${objects[@]}"
mkdir -p -- "$output_dir/include"
cp -a -- "$generated_dir/include/." "$output_dir/include/"
cp -- "$source_dir/guest/wani-sdk.h" "$output_dir/include/"
cp -- "$source_dir/guest/pe.h" "$output_dir/include/wani-pe.h"
cc -std=c11 -Wall -Wextra -Werror "$source_dir/sdk/pe/catalog.c" -o "$output_dir/objects/pe-catalog"
"$output_dir/objects/pe-catalog" > "$output_dir/pe-exports.json"
git -C "$source_dir" rev-parse HEAD > "$output_dir/source-revision.txt"
printf 'Built WANI wasm%s SDK at %s\n' "$address_bits" "$output_dir"
