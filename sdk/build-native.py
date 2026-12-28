# SPDX-License-Identifier: Apache-2.0
"""Build a native SDK from the shared SDK source plan and interface policy."""
import argparse
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def run(*args, **kwargs):
    arguments = [str(arg) for arg in args]
    if os.name == "nt" and len(subprocess.list2cmdline(arguments)) > 7000:
        with tempfile.TemporaryDirectory(prefix="wani-llvm-") as directory:
            response = Path(directory) / "arguments.rsp"
            response.write_text(subprocess.list2cmdline(arguments[1:]), encoding="utf-8")
            subprocess.run([arguments[0], "@" + str(response)], check=True, **kwargs)
    else:
        subprocess.run(arguments, check=True, **kwargs)


def build(root, sdk, llvm_bin, wine):
    sdk.mkdir(parents=True, exist_ok=True)
    generated = sdk / "generated"
    objects = sdk / "objects"
    objects.mkdir(exist_ok=True)
    licenses = sdk / "licenses"
    licenses.mkdir(exist_ok=True)
    plan = module("build_plan", root / "sdk/build-plan.py")
    identity = module("native_identity", root / "sdk/native-identity.py").identity(root)
    (sdk / "native-identity.txt").write_text(identity + "\n")
    (sdk / "native-abi.h").write_text(f'#define WANI_NATIVE_SDK_ID "{identity}"\n')

    def tool(name):
        if llvm_bin:
            return str(llvm_bin / (name + (".exe" if os.name == "nt" else "")))
        return shutil.which(name + "-18") or shutil.which(name) or name

    environment = dict(os.environ, WANI_LLVM_NM=tool("llvm-nm"), WANI_LLVM_DIS=tool("llvm-dis"), WANI_CLANG=tool("clang"), WANI_WINE=str(wine))
    flags = ["--target=x86_64-w64-windows-gnu", "-O2", "-ffreestanding", "-fshort-wchar", "-fno-stack-protector",
             "-fno-emulated-tls", "-fno-builtin", "-nostdlibinc", "-fms-extensions", "-DUSE_COMPILER_EXCEPTIONS",
             "-D__WINE_PE_BUILD", "-DWANI_GUEST", "-DWANI_NATIVE_PE", "-D_WIN32", "-D_WIN64", "-DWIN32_LEAN_AND_MEAN",
             "-DDECLSPEC_IMPORT=", "-D_ACRTIMP=", "-DWINE_NO_DEBUG_MSGS", "-DWINE_NO_TRACE_MSGS", "-DCOM_NO_WINDOWS_H"]
    for include in (generated / "include/msvcrt", generated / "include", root / "guest", root / "src", generated):
        flags += ["-I", str(include)]
    implementation, math = [], []
    for unit in plan.units(root, generated, "native64"):
        output = objects / (unit["name"] + ".bc")
        run(tool("clang"), *flags, *unit["flags"], "-emit-llvm", "-c", unit["source"], "-o", output)
        (math if unit["name"].startswith("musl-") else implementation).append(output)
    run(tool("llvm-link"), *implementation, "-o", sdk / "implementation.bc")
    run(tool("llvm-link"), *math, "--override=" + str(sdk / "implementation.bc"), "-o", sdk / "guest.bc")
    run(sys.executable, root / "sdk/native-exports.py", sdk, env=environment)
    run(tool("clang"), *flags, "-emit-llvm", "-c", sdk / "native-exports.c", "-o", objects / "native-exports.bc")
    run(tool("llvm-link"), sdk / "guest.bc", objects / "native-exports.bc", "-o", sdk / "exports.bc")
    roots = ["wani_native_main", "wani_thread_start", "wani_native_guest_teb", "wani_native_image_base",
             "wani_native_register_module", "wani_native_sdk_identity", "wani_finish_guest"]
    roots += (sdk / "native-public.txt").read_text().split(",")
    roots += (sdk / "native-assembly.txt").read_text().split(",")
    run(tool("opt"), "-passes=internalize,globaldce", "-internalize-public-api-list=" + ",".join(roots),
        sdk / "exports.bc", "-o", sdk / "win32.bc")
    run(tool("llc"), "-filetype=obj", sdk / "win32.bc", "-o", sdk / "guest.obj")
    names = set((sdk / "native-symbols.txt").read_text().splitlines())
    names.update((root / "sdk/native.def").read_text().splitlines())
    names.discard("EXPORTS")
    names.discard("")
    mapping = ["--redefine-sym", "___chkstk_ms=__chkstk"]
    for name in sorted(names):
        mapping += ["--redefine-sym", name + "=guest_" + name]
    # Response files avoid the Windows command-line length limit.
    response = objects / "namespace.rsp"
    response.write_text("\n".join(mapping) + "\n")
    run(tool("llvm-objcopy"), "@" + str(response), sdk / "guest.obj", sdk / "win32.obj")
    (sdk / "wani-win32.def").write_text("EXPORTS\n" + "".join(f"{name}=guest_{name}\n" for name in sorted(names)))
    run(sys.executable, root / "sdk/native-bindings.py", sdk, env=environment)
    shutil.copyfile(generated / "COPYING.LIB", licenses / "Wine-LGPL-2.1.txt")
    shutil.copyfile(generated / "libs/musl/COPYRIGHT", licenses / "musl-COPYRIGHT.txt")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--llvm-bin", type=Path)
    parser.add_argument("--wine", type=Path, default=Path(__file__).resolve().parents[1] / "third_party/wine")
    args = parser.parse_args()
    build(Path(__file__).resolve().parents[1], args.output.resolve(), args.llvm_bin, args.wine.resolve())
