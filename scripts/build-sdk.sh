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
compiler=(zig cc)
c_abi=wasm
if [[ $address_bits == 64 && -n ${WANI_CLANG:-} ]]; then
    compiler=("$WANI_CLANG")
    flags[1]=wasm64-unknown-unknown
    flags+=(-Xclang -target-abi -Xclang llp64)
    macros=$("${compiler[@]}" -target wasm64-unknown-unknown -Xclang -target-abi -Xclang llp64 -dM -E -x c /dev/null)
    [[ $macros == *'#define __WANI_LLP64__ 1'* && $macros == *'#define __SIZEOF_LONG__ 4'* && $macros == *'#define __SIZEOF_POINTER__ 8'* ]] || {
        printf 'The compiler must provide the WANI LLP64 C data model.\n' >&2
        exit 1
    }
    c_abi=llp64
fi
objects=()
python3 "$source_dir/sdk/build-plan.py" --generated "$generated_dir" --backend "wasm$address_bits" > "$output_dir/build-plan.json"
while IFS= read -r -d '' field; do
    unit_flags=()
    name=$field
    IFS= read -r -d '' unit
    IFS= read -r -d '' count
    for ((i=0; i<count; ++i)); do
        IFS= read -r -d '' field
        unit_flags+=("$field")
    done
    object="$output_dir/objects/$name.o"
    "${compiler[@]}" "${flags[@]}" "${unit_flags[@]}" -c "$unit" -o "$object"
    objects+=("$object")
done < <(python3 - "$output_dir/build-plan.json" <<'PLAN'
import json, sys
for unit in json.load(open(sys.argv[1])):
    for value in [unit["name"], unit["source"], len(unit["flags"]), *unit["flags"]]:
        sys.stdout.buffer.write(str(value).encode() + b"\0")
PLAN
)
rm -f -- "$output_dir/lib/wani-win32.a"
zig ar rcs "$output_dir/lib/wani-win32.a" "${objects[@]}"
zig build-lib -target "$target" -mcpu=baseline+atomics+bulk_memory -O ReleaseFast -fstrip -fcompiler-rt \
    -femit-bin="$output_dir/lib/wani-compiler-rt.a"
zig ar qLs "$output_dir/lib/wani-win32.a" "$output_dir/lib/wani-compiler-rt.a"
printf '%s\n' "$c_abi" > "$output_dir/c-abi.txt"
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
discovery_clang=${WANI_CLANG:-${WANI_DISCOVERY_CLANG:-clang}}
if [[ -z ${WANI_CLANG:-} && -z ${WANI_DISCOVERY_CLANG:-} ]] && command -v clang-18 >/dev/null; then
    discovery_clang=clang-18
fi
uv run --no-project python "$source_dir/sdk/pe/discover.py" \
    --archive "$output_dir/lib/wani-win32.a" --wine "$wine_dir" \
    --generated "$generated_dir" --output "$output_dir" \
    --base "$output_dir/objects/pe-overrides.json" --address-bits "$address_bits" --c-abi "$c_abi" --clang "$discovery_clang"
bridge_target=$target
if [[ $c_abi == llp64 ]]; then bridge_target=wasm64-windows-gnu; fi
zig build-obj -target "$bridge_target" -mcpu=baseline+atomics+bulk_memory -O ReleaseFast \
    -femit-bin="$output_dir/objects/pe-bridge.o" --dep pe-types --dep manifest --dep names --dep sdk_names \
    -Mroot="$source_dir/sdk/pe/bridge.zig" -target "$bridge_target" \
    -Mpe-types="$output_dir/pe-types.zig" -Mmanifest="$output_dir/pe-auto.tsv" -Mnames="$output_dir/pe-names.tsv" -Msdk_names="$output_dir/sdk-names.tsv"
zig ar r "$output_dir/lib/wani-win32.a" "$output_dir/objects/pe-bridge.o"
git -C "$source_dir" rev-parse HEAD > "$output_dir/source-revision.txt"
printf 'Built WANI wasm%s SDK at %s\n' "$address_bits" "$output_dir"
