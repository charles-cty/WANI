# SPDX-License-Identifier: Apache-2.0
"""Build Wine PE DLLs and link the WANI NT adapter into ntdll."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import hashlib
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def run(*args, **kwargs):
    subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def build(root, sdk, llvm_bin, wine, wine_build, jobs):
    sdk.mkdir(parents=True, exist_ok=True)
    generated = sdk / "generated"
    objects = sdk / "objects"
    objects.mkdir(exist_ok=True)
    runtime = sdk / "wine"
    runtime.mkdir(exist_ok=True)
    licenses = sdk / "licenses"
    licenses.mkdir(exist_ok=True)
    plan = module("build_plan", root / "sdk/build-plan.py")
    identity = module("native_identity", root / "sdk/native-identity.py").identity(root)
    (sdk / "native-identity.txt").unlink(missing_ok=True)
    (sdk / "native-abi.h").write_text(f'#define WANI_NATIVE_SDK_ID "{identity}"\n')

    def tool(name):
        if llvm_bin:
            return str(llvm_bin / name)
        return shutil.which(name + "-20") or shutil.which(name + "-18") or shutil.which(name) or name

    version = subprocess.check_output([tool("clang"), "--version"], text=True)
    if not (match := re.search(r"clang version (\d+)", version)) or int(match[1]) < 20:
        raise RuntimeError("Clang 20 or later is required for native Wine SEH")

    # Keep the DLL source tree separate from the shared static-SDK patches.
    revision = subprocess.check_output(["git", "-C", wine, "rev-parse", "HEAD"], text=True).strip()
    if revision != (root / "sdk/wine-revision.txt").read_text().strip():
        raise RuntimeError("Unexpected Wine revision")
    patches = sorted((root / "patches/wine/native").glob("*.patch"))
    source_id = revision + ":" + hashlib.sha256(b"".join(patch.read_bytes() for patch in patches)).hexdigest()
    wine_source = sdk / "wine-source"
    stamp = sdk / ".wine-source-id"
    if not stamp.is_file() or stamp.read_text().strip() != source_id:
        if wine_source.exists():
            shutil.rmtree(wine_source)
        wine_source.mkdir()
        archive = sdk / "wine-source.tar"
        run("git", "-C", wine, "archive", "--format=tar", "--output=" + str(archive), "HEAD")
        run("tar", "-xf", archive, "-C", wine_source)
        archive.unlink()
        for patch in patches:
            run("git", "-C", wine_source, "--git-dir=" + str(wine_source / ".git"), "apply", "--no-index", patch)
        stamp.write_text(source_id + "\n")
    wine = wine_source
    shutil.copyfile(root / "guest/version.h", wine / "dlls/ntdll/wani-native-version.h")

    # Wine owns each module's complete source plan, exports and import libraries.
    toolchain = sdk / "toolchain"
    toolchain.mkdir(exist_ok=True)
    for name in ("clang", "lld-link", "ld.lld", "llvm-dlltool", "llvm-strip"):
        link = toolchain / name
        link.unlink(missing_ok=True)
        link.symlink_to(Path(tool(name)).resolve())
    os.environ["PATH"] = str(toolchain) + os.pathsep + os.environ["PATH"]
    wine_build.mkdir(parents=True, exist_ok=True)
    configuration = "clang-seh-v2"
    config_stamp = wine_build / ".wani-configuration"
    if not config_stamp.is_file() or config_stamp.read_text().strip() != configuration:
        if (wine_build / "Makefile").is_file():
            run("make", "clean", cwd=wine_build)
        run(wine / "configure", "--enable-archs=x86_64", "--disable-tests", "--without-x",
            "--without-wayland", "--without-freetype", "--with-mingw=clang", cwd=wine_build,
            env=dict(os.environ, x86_64_CFLAGS="-O2 -DWANI_NATIVE_PE -DWINE_NO_DEBUG_MSGS -DWINE_NO_TRACE_MSGS"))
        config_stamp.write_text(configuration + "\n")
    modules = ("ntdll", "kernelbase", "kernel32", "ucrtbase", "msvcrt", "vcruntime140", "vcruntime140_1",
               "bcryptprimitives", "shlwapi", "advapi32", "sechost", "user32", "win32u",
               "gdi32", "version", "apisetschema", "ws2_32", "authz", "sspicli", "wkscli", "netutils",
               "cryptbase", "shcore")
    run("make", f"-j{jobs}", *(f"dlls/{name}/x86_64-windows/{name}.dll" for name in modules),
        "dlls/kernel32/x86_64-windows/libkernel32.a", "dlls/ntdll/x86_64-windows/libntdll.a", cwd=wine_build)
    winebuild = wine_build / "tools/winebuild/winebuild"
    winegcc = wine_build / "tools/winegcc/winegcc"
    nt_spec = wine / "dlls/ntdll/ntdll.spec"
    stripped_exports = {"wine_get_version", "wine_get_build_id", "wine_get_host_version"}
    nt_spec_filtered = sdk / "ntdll-upstream.spec"
    nt_spec_filtered.write_text("".join(
        line for line in nt_spec.read_text().splitlines(keepends=True)
        if not any(re.search(r'(?<![A-Za-z0-9_])' + name + r'\s*\(', line) for name in stripped_exports)
    ))
    definition = subprocess.check_output([winebuild, "-b", "x86_64-w64-mingw32", "--def", "-E", nt_spec_filtered], text=True)
    # This is a linker namespace operation. Wine's specification remains the
    # authority for every public NT export, including aliases and data.
    public = set()
    for line in definition.splitlines():
        fields = line.strip().split()
        if fields and "@" in line:
            public.update(fields[0].split("="))
    flags = ["--target=x86_64-w64-windows-gnu", "-O2", "-ffreestanding", "-funwind-tables", "-fshort-wchar", "-fno-stack-protector",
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
    identity_source = objects / "identity.c"
    identity_source.write_text(f'const char* wani_native_sdk_identity(void) {{ return "{identity}"; }}\n')
    run(tool("clang"), *flags, "-emit-llvm", "-c", identity_source, "-o", objects / "identity.bc")
    implementation.append(objects / "identity.bc")
    run(tool("llvm-link"), *implementation, "-o", sdk / "implementation.bc")
    run(tool("llvm-link"), *math, "--override=" + str(sdk / "implementation.bc"), "-o", sdk / "guest.bc")
    spec = sdk / "ntdll.spec"
    spec.write_text(nt_spec_filtered.read_text() + "\n" + (root / "sdk/native-runtime.spec").read_text())
    roots = set(public)
    roots.add("wani_nls_code_pages")
    for line in (root / "sdk/native-runtime.spec").read_text().splitlines():
        match = re.match(r'(?:@|\d+)\s+\w+(?:\s+-\w+)*\s+(\w+)\([^)]*\)(?:\s+(\w+))?', line)
        if match:
            roots.add((match[2] or match[1]).removeprefix("guest_"))
    ir = subprocess.check_output([tool("llvm-dis"), sdk / "guest.bc", "-o", "-"], text=True)
    assembly = "\n".join(line for line in ir.splitlines() if line.startswith("module asm "))
    roots.update(name for name in re.findall(r'@([A-Za-z_][A-Za-z_0-9]*)', ir)
                 if re.search(r'(?<![A-Za-z_0-9])' + re.escape(name) + r'(?![A-Za-z_0-9])', assembly))
    run(tool("opt"), "-passes=internalize,globaldce", "-internalize-public-api-list=" + ",".join(sorted(roots)),
        sdk / "guest.bc", "-o", sdk / "nt-adapter.bc")
    run(tool("llc"), "-function-sections", "-data-sections", "-filetype=obj", sdk / "nt-adapter.bc", "-o", sdk / "guest.obj")
    symbols = subprocess.check_output([tool("llvm-nm"), "--defined-only", "--extern-only", "--format=posix", sdk / "guest.obj"], text=True)
    mapping = ["--redefine-sym", "___chkstk_ms=__chkstk"]
    for line in symbols.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[1] not in {"T", "D", "B", "R"}:
            continue
        name = fields[0]
        if name not in public and not name.startswith("wani_"):
            mapping += ["--redefine-sym", name + "=guest_" + name]
    response = objects / "namespace.rsp"
    response.write_text("\n".join(mapping) + "\n")
    run(tool("llvm-objcopy"), "@" + str(response), sdk / "guest.obj", sdk / "nt-adapter.obj")
    run(sys.executable, root / "sdk/native-bindings.py", sdk)
    run(tool("llvm-dlltool"), "-m", "i386:x86-64", "-d", sdk / "native-pal.def", "-l", sdk / "libwani-pal.a")

    # The adapter precedes Wine's platform defaults. LLD keeps the first
    # definition at this boundary and preserves COFF TLS section relocations.
    nt_objects = sorted((wine_build / "dlls/ntdll/x86_64-windows").glob("*.o"))
    compiler = tool("clang") + " --target=x86_64-w64-windows-gnu -fuse-ld=" + tool("ld.lld")
    run(winegcc, "--wine-objdir", wine_build, "--cc-cmd=" + compiler,
        "-b", "x86_64-w64-mingw32", "-shared", "-nodefaultlibs", "-Wl,--wine-builtin",
        "-Wl,--allow-multiple-definition", "-Wl,--undefined=_tls_used", "-o", runtime / "ntdll.dll", spec,
        sdk / "nt-adapter.obj", *nt_objects, wine_build / "dlls/ntdll/version.res",
        sdk / "libwani-pal.a", *(wine_build / f"libs/{name}/x86_64-windows/lib{library}.a"
            for name, library in (("symcrypt", "symcrypt"), ("zlib", "z"), ("musl", "musl"),
                                  ("winecrt0", "winecrt0"), ("compiler-rt", "compiler-rt"))))
    for name in modules:
        if name != "ntdll":
            shutil.copyfile(wine_build / f"dlls/{name}/x86_64-windows/{name}.dll", runtime / f"{name}.dll")
    virtual_exports = json.loads((root / "sdk/native-contract.json").read_text())["virtual_exports"]
    for library in virtual_exports:
        name = Path(library).stem
        run(tool("clang"), "--target=x86_64-w64-windows-gnu", "-fuse-ld=" + tool("ld.lld"),
            "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fshort-wchar",
            "-shared", "-nostdlib", "-Wl,--entry,DllMain",
            "-I", str(root / "src"), "-I", str(root / "sdk/virtual"),
            str(root / "sdk/virtual" / f"{name}.c"),
            str(wine_build / "dlls/kernel32/x86_64-windows/libkernel32.a"),
            str(wine_build / "dlls/ntdll/x86_64-windows/libntdll.a"),
            "-o", str(runtime / f"{name}.dll"))
    inspector = module("native_pe", root / "sdk/native-pe.py")
    manifest = inspector.package_manifest(runtime, wine, revision, identity)
    (runtime / "native-package.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (runtime / "native-package.sha256").write_text(identity + "\n" + "".join(
        details["sha256"] + " " + name + "\n" for name, details in sorted(manifest["modules"].items())))
    report = inspector.Inspector(runtime).verify_package()
    if report["issues"]:
        raise RuntimeError("Native package dependency check failed: " + json.dumps(report["issues"]))
    shutil.copyfile(generated / "COPYING.LIB", licenses / "Wine-LGPL-2.1.txt")
    shutil.copyfile(generated / "libs/musl/COPYRIGHT", licenses / "musl-COPYRIGHT.txt")
    shutil.copyfile(wine / "libs/symcrypt/LICENSE.txt", licenses / "SymCrypt-LICENSE.txt")
    shutil.copyfile(wine / "libs/zlib/LICENSE", licenses / "zlib-LICENSE.txt")
    for name in ("native-capabilities.json", "native-exports.c", "native-public.txt", "native-symbols.txt",
                 "native-assembly.txt", "win32.obj", "wani-win32.def"):
        (sdk / name).unlink(missing_ok=True)
    # Publish the identity only if all outputs match the current source inputs.
    if module("final_identity", root / "sdk/native-identity.py").identity(root) != identity:
        raise RuntimeError("Native SDK inputs changed during the build; rebuild the package")
    (sdk / "native-identity.txt").write_text(identity + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--llvm-bin", type=Path)
    parser.add_argument("--wine", type=Path, default=Path(__file__).resolve().parents[1] / "third_party/wine")
    parser.add_argument("--wine-build", type=Path)
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    sdk = args.output.resolve()
    build(Path(__file__).resolve().parents[1], sdk, args.llvm_bin, args.wine.resolve(),
          (args.wine_build or sdk / "wine-pe-build").resolve(), args.jobs)
