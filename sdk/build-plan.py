# SPDX-License-Identifier: Apache-2.0
"""Return the common Wine/WANI compilation units for each SDK backend."""
import argparse
import json
from pathlib import Path
import re


def units(root, generated, backend):
    result = []

    def add(name, source, flags=()):
        result.append({"name": name, "source": str(source), "flags": list(flags)})

    for unit in (root / "sdk/wine-sources.txt").read_text().splitlines():
        add("wine-" + unit.replace("/", "-").removesuffix(".c"), generated / "dlls" / unit,
            ("-D__WINESRC__", "-include", str(root / "guest/wine-platform.h")))
    for name in (root / "sdk/guest-sources.txt").read_text().splitlines():
        if backend == "native64" and name == "rtl-strings":
            continue  # The native ntdll supplies Wine's complete RTL strings.
        flags = []
        if name.startswith("nt-") or name == "process":
            flags += ["-D__WINESRC__"]
        if name in {"crt-thread", "crt-signals", "crt-format"}:
            flags += ["-D__WINESRC__", "-D_CORECRT_BUILD", "-D_MSVCR_VER=140",
                      "-I", str(generated / "dlls/msvcrt")]
        add(name, root / "guest" / (name + ".c"), flags)
    add("entry", root / "guest" / ("native-entry.c" if backend == "native64" else "entry.c"))
    if backend != "native64":
        add("wasm-runtime", root / "guest/wasm-runtime.c")
    if backend == "native64":
        add("native-exceptions", root / "guest/native-exceptions.c")
        add("native-loader", root / "guest/native-loader.c")
    for unit in (root / "sdk/crt-sources.txt").read_text().splitlines():
        flags = ["-D__WINESRC__", "-D_CORECRT_BUILD", "-D_MSVCR_VER=140", "-I", str(generated / "dlls/msvcrt"),
                 "-include", str(root / "guest/crt-platform.h")]
        if unit == "dlls/msvcrt/main.c":
            flags += ["-DDllMain=wani_crt_dll_main"]
        add(unit.replace("/", "-").removesuffix(".c"), generated / unit, flags)
    makefile = (generated / "libs/musl/Makefile.in").read_text()
    for unit in re.findall(r"^\s+(src/\S+\.c)", makefile, re.M):
        add("musl-" + unit.replace("/", "-").removesuffix(".c"), generated / "libs/musl" / unit,
            ("-D_ACRTIMP=", "-D_NO_CRT_MATH_INLINE", "-I", str(generated / "libs/musl/src/internal"),
             "-I", str(generated / "libs/musl/arch/generic")))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--generated", type=Path, required=True)
    parser.add_argument("--backend", choices=["native64", "wasm32", "wasm64"], required=True)
    args = parser.parse_args()
    print(json.dumps(units(args.source, args.generated, args.backend)))
