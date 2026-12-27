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
mkdir -p "$output_dir/lib" "$output_dir/objects"
bash "$source_dir/scripts/prepare-wine.sh" "$generated_dir" --win32

target="wasm$address_bits-freestanding"
flags=(-target "$target" -O2 -ffreestanding -matomics -mbulk-memory \
    -fshort-wchar -fno-builtin -nostdlibinc -D_WIN32 -DWANI_GUEST -DWIN32_LEAN_AND_MEAN -DWINE_NO_DEBUG_MSGS -DWINE_NO_TRACE_MSGS \
    -DCOM_NO_WINDOWS_H -ffunction-sections -fdata-sections \
    -I "$generated_dir/include/msvcrt" -I "$generated_dir/include" -I "$source_dir/guest" -I "$source_dir/src"
    -I "$generated_dir")
if [[ $address_bits == 64 ]]; then
    flags+=(-D_WIN64)
fi
objects=()
while IFS= read -r unit; do
    name=${unit##*/}
    if [[ $name == main.c ]]; then name=bcryptprimitives.c; fi
    object="$output_dir/objects/wine-${name%.c}.o"
    zig cc "${flags[@]}" -D__WINESRC__ -include "$source_dir/guest/wine-platform.h" \
        -c "$generated_dir/dlls/$unit" -o "$object"
    objects+=("$object")
done < "$source_dir/sdk/wine-sources.txt"
while IFS= read -r name; do
    object="$output_dir/objects/$name.o"
    internal=()
    if [[ $name == nt-* || $name == process ]]; then internal+=(-D__WINESRC__); fi
    if [[ $name == crt-thread || $name == crt-signals || $name == crt-format ]]; then
        internal+=(-D__WINESRC__ -D_CORECRT_BUILD -D_MSVCR_VER=140 -I "$generated_dir/dlls/msvcrt")
    fi
    zig cc "${flags[@]}" "${internal[@]}" -c "$source_dir/guest/$name.c" -o "$object"
    objects+=("$object")
done < <(cat "$source_dir/sdk/guest-sources.txt"; echo entry)
while IFS= read -r unit; do
    name=${unit//\//-}
    object="$output_dir/objects/${name%.c}.o"
    internal=()
    if [[ $unit == dlls/msvcrt/main.c ]]; then internal+=(-DDllMain=wani_crt_dll_main); fi
    zig cc "${flags[@]}" "${internal[@]}" -D__WINESRC__ -D_CORECRT_BUILD -D_MSVCR_VER=140 \
        -I "$generated_dir/dlls/msvcrt" \
        -include "$source_dir/guest/crt-platform.h" -c "$generated_dir/$unit" -o "$object"
    objects+=("$object")
done < "$source_dir/sdk/crt-sources.txt"
while IFS= read -r unit; do
    name=${unit//\//-}
    object="$output_dir/objects/musl-${name%.c}.o"
    zig cc "${flags[@]}" -D_ACRTIMP= -D_NO_CRT_MATH_INLINE \
        -I "$generated_dir/libs/musl/src/internal" -I "$generated_dir/libs/musl/arch/generic" \
        -c "$generated_dir/libs/musl/$unit" -o "$object"
    objects+=("$object")
done < <(sed -n '/^SOURCES =/,$p' "$generated_dir/libs/musl/Makefile.in" | sed -n 's/^[[:space:]]*\(src\/[^[:space:]]*\.c\).*/\1/p')
rm -f -- "$output_dir/lib/wani-win32.a"
zig ar rcs "$output_dir/lib/wani-win32.a" "${objects[@]}"
zig build-lib -target "$target" -mcpu=baseline+atomics+bulk_memory -O ReleaseFast -fstrip -fcompiler-rt \
    -femit-bin="$output_dir/lib/wani-compiler-rt.a"
zig ar qLs "$output_dir/lib/wani-win32.a" "$output_dir/lib/wani-compiler-rt.a"
printf 'wasm\n' > "$output_dir/c-abi.txt"
mkdir -p -- "$output_dir/include"
cp -a -- "$generated_dir/include/." "$output_dir/include/"
cp -- "$source_dir/guest/wani-sdk.h" "$output_dir/include/"
cp -- "$source_dir/guest/wani-nt.h" "$output_dir/include/"
cp -- "$source_dir/guest/pe.h" "$output_dir/include/wani-pe.h"
cp -- "$source_dir/guest/crt-domain.h" "$output_dir/include/"
mkdir -p -- "$output_dir/licenses"
cp -- "$generated_dir/COPYING.LIB" "$output_dir/licenses/Wine-LGPL-2.1.txt"
cp -- "$generated_dir/libs/musl/COPYRIGHT" "$output_dir/licenses/musl-COPYRIGHT.txt"
zig_root=$(dirname -- "$(readlink -f -- "$(command -v zig)")")
cp -- "$zig_root/LICENSE" "$output_dir/licenses/Zig-LICENSE.txt"
cc -std=c11 -Wall -Wextra -Werror "$source_dir/sdk/pe/catalog.c" -o "$output_dir/objects/pe-catalog"
"$output_dir/objects/pe-catalog" > "$output_dir/objects/pe-overrides.json"
uv run --no-project python "$source_dir/sdk/pe/discover.py" \
    --archive "$output_dir/lib/wani-win32.a" --wine "$wine_dir" \
    --generated "$generated_dir" --output "$output_dir" \
    --base "$output_dir/objects/pe-overrides.json" --address-bits "$address_bits"
zig build-obj -target "$target" -mcpu=baseline+atomics+bulk_memory -O ReleaseFast \
    -femit-bin="$output_dir/objects/pe-bridge.o" --dep pe-types --dep manifest --dep names --dep sdk_names \
    -Mroot="$source_dir/sdk/pe/bridge.zig" -target "$target" \
    -Mpe-types="$output_dir/pe-types.zig" -Mmanifest="$output_dir/pe-auto.tsv" -Mnames="$output_dir/pe-names.tsv" -Msdk_names="$output_dir/sdk-names.tsv"
zig ar r "$output_dir/lib/wani-win32.a" "$output_dir/objects/pe-bridge.o"
git -C "$source_dir" rev-parse HEAD > "$output_dir/source-revision.txt"
printf 'Built WANI wasm%s SDK at %s\n' "$address_bits" "$output_dir"
