#!/usr/bin/env bash
# Build the x64 Win32 SDK with LLVM on Linux or WSL. MSVC links the worker DLL.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
mkdir -p "${1:?Specify the SDK output directory}"
sdk=$(cd "$1" && pwd)
g=$sdk/generated
mkdir -p "$sdk/objects" "$sdk/licenses"
bash "$root/scripts/prepare-wine.sh" "$g" --win64
cp "$g/COPYING.LIB" "$sdk/licenses/Wine-LGPL-2.1.txt"
flags=(--target=x86_64-w64-windows-gnu -O2 -ffreestanding -fshort-wchar -fno-stack-protector
    -fno-emulated-tls -nostdlibinc -DWANI_GUEST -DWANI_NATIVE_PE -D_WIN32 -D_WIN64 -DWIN32_LEAN_AND_MEAN
    -DDECLSPEC_IMPORT= -D_ACRTIMP= -DWINE_NO_DEBUG_MSGS -DWINE_NO_TRACE_MSGS -DCOM_NO_WINDOWS_H
    -I "$g/include/msvcrt" -I "$g/include" -I "$root/guest" -I "$root/src" -I "$g")
objects=()
compile_unit() {
    local output="$sdk/objects/$1.bc"
    shift
    clang-18 "${flags[@]}" -emit-llvm -c "$@" -o "$output"
    objects+=("$output")
}
while IFS= read -r unit; do
    compile_unit "wine-${unit##*/}" -D__WINESRC__ -include "$root/guest/wine-platform.h" "$g/dlls/$unit"
done < "$root/sdk/wine-sources.txt"
while IFS= read -r name; do
    case "$name" in crt-*) continue ;; esac
    internal=()
    if [[ $name == nt-* || $name == process ]]; then internal+=(-D__WINESRC__); fi
    compile_unit "$name" "${internal[@]}" "$root/guest/$name.c"
done < "$root/sdk/guest-sources.txt"
compile_unit native-entry "$root/guest/native-entry.c"
llvm-link-18 "${objects[@]}" -o "$sdk/guest.bc"
python3 "$root/sdk/native-exports.py" "$sdk"
compile_unit native-exports "$sdk/native-exports.c"
llvm-link-18 "${objects[@]}" -o "$sdk/guest.bc"
exports=$(cat "$sdk/native-public.txt")
opt-18 -passes=internalize,globaldce -internalize-public-api-list="wani_native_main,wani_thread_start,wani_native_guest_teb,wani_native_image_base,wani_native_register_module,$exports" \
    "$sdk/guest.bc" -o "$sdk/win32.bc"
llc-18 -filetype=obj "$sdk/win32.bc" -o "$sdk/guest.obj"
# Keep the worker CRT and the SDK in separate symbol namespaces.
symbols=(--redefine-sym ___chkstk_ms=__chkstk)
echo EXPORTS > "$sdk/wani-win32.def"
while read -r name; do
    symbols+=(--redefine-sym "$name=guest_$name")
done < <(cat "$root/sdk/native.def" "$root/sdk/native-pe.def" | sort -u | sed '/^EXPORTS$/d')
while read -r name; do
    echo "$name=guest_$name" >> "$sdk/wani-win32.def"
done < <(tail -n +2 "$root/sdk/native.def")
llvm-objcopy-18 "${symbols[@]}" "$sdk/guest.obj" "$sdk/win32.obj"
python3 "$root/sdk/native-bindings.py" "$sdk"
git -C "$root" rev-parse HEAD > "$sdk/source-revision.txt"
