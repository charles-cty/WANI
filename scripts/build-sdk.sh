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
uv run --no-project python "$source_dir/sdk/embed-nls.py" "$wine_dir/nls" "$generated_dir/wani-nls-data.h"
git -C "$wine_dir" archive --format=tar HEAD -- COPYING.LIB include \
    dlls/kernelbase/file.c dlls/kernelbase/volume.c dlls/kernelbase/memory.c \
    dlls/kernelbase/process.c dlls/kernelbase/sync.c dlls/kernelbase/path.c dlls/kernelbase/string.c dlls/kernelbase/kernelbase.h \
    dlls/bcryptprimitives/main.c dlls/msvcrt dlls/ucrtbase dlls/ntdll/rtlbitmap.c \
    dlls/ntdll/actctx.c dlls/ntdll/ntdll_misc.h dlls/ntdll/unixlib.h dlls/ntdll/error.h libs/musl | tar -xf - -C "$generated_dir"
cp -- "$generated_dir/dlls/ntdll/error.h" "$generated_dir/include/wani-nt-error-table.h"
for patch in "$source_dir"/patches/wine/*.patch; do
    git -C "$generated_dir" --git-dir="$generated_dir/.git" apply --no-index "$patch"
done
for name in wtypesbase wtypes unknwn objidlbase objidl shtypes propidl oaidl oleidl servprov msxml urlmon; do
    widl --win32 --nostdinc -I "$generated_dir/include" -h \
        -o "$generated_dir/include/$name.h" "$generated_dir/include/$name.idl"
done

target="wasm$address_bits-freestanding"
flags=(-target "$target" -O2 -ffreestanding -matomics -mbulk-memory \
    -fshort-wchar -fno-builtin -nostdlibinc -D_WIN32 -DWIN32_LEAN_AND_MEAN -DWINE_NO_DEBUG_MSGS -DWINE_NO_TRACE_MSGS \
    -DCOM_NO_WINDOWS_H -ffunction-sections -fdata-sections \
    -I "$generated_dir/include/msvcrt" -I "$generated_dir/include" -I "$source_dir/guest" -I "$source_dir/src"
    -I "$generated_dir")
if [[ $address_bits == 64 ]]; then
    flags+=(-D_WIN64)
fi
objects=()
for name in file volume memory process sync path string; do
    object="$output_dir/objects/wine-$name.o"
    zig cc "${flags[@]}" -D__WINESRC__ -include "$source_dir/guest/wine-platform.h" \
        -c "$generated_dir/dlls/kernelbase/$name.c" -o "$object"
    objects+=("$object")
done
object="$output_dir/objects/wine-bcryptprimitives.o"
zig cc "${flags[@]}" -D__WINESRC__ -include "$source_dir/guest/wine-platform.h" \
    -c "$generated_dir/dlls/bcryptprimitives/main.c" -o "$object"
objects+=("$object")
object="$output_dir/objects/wine-actctx.o"
zig cc "${flags[@]}" -D__WINESRC__ -include "$source_dir/guest/wine-platform.h" \
    -c "$generated_dir/dlls/ntdll/actctx.c" -o "$object"
objects+=("$object")
for name in nt start entry error memory process thread file-policy pe crt crt-thread crt-signals crt-float crt-format nls nt-nls token wnf nt-compat version rtl-path rtl-strings image parameters console modules format activation debug child pipe device mountmgr condrv event timer completion factory async apc locks pool alpc registry; do
    object="$output_dir/objects/$name.o"
    internal=()
    if [[ $name == nt || $name == process ]]; then internal+=(-D__WINESRC__); fi
    if [[ $name == crt-thread || $name == crt-signals || $name == crt-format ]]; then
        internal+=(-D__WINESRC__ -D_CORECRT_BUILD -D_MSVCR_VER=140 -I "$generated_dir/dlls/msvcrt")
    fi
    zig cc "${flags[@]}" "${internal[@]}" -c "$source_dir/guest/$name.c" -o "$object"
    objects+=("$object")
done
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
