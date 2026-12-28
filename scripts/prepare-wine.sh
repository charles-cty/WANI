#!/usr/bin/env bash
# Export a clean copy for each SDK. Keep the pinned submodule read-only.
set -euo pipefail
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
generated_dir=$1
wine_dir="${WANI_WINE:-$source_dir/third_party/wine}"
expected_wine=$(cat "$source_dir/sdk/wine-revision.txt")
test "$(git -C "$wine_dir" rev-parse HEAD)" = "$expected_wine"
if [[ "${3:-}" != --native ]]; then
    test "$(git -C "$source_dir" rev-parse HEAD:third_party/wine)" = "$expected_wine"
fi
mkdir -p -- "$generated_dir"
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
    widl "$2" --nostdinc -I "$generated_dir/include" -h \
        -o "$generated_dir/include/$name.h" "$generated_dir/include/$name.idl"
done
