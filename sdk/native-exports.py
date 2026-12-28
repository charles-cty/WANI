# SPDX-License-Identifier: Apache-2.0
"""Build the native PE module catalog from the pinned Wine specifications."""
import importlib.util
from pathlib import Path
import re
import os
import json
import subprocess
import sys

sys.dont_write_bytecode = True

root = Path(__file__).resolve().parents[1]
sdk = Path(sys.argv[1])
wine = Path(os.environ.get("WANI_WINE", root / "third_party/wine"))
spec = importlib.util.spec_from_file_location("pe_discover", root / "sdk/pe/discover.py")
discover = importlib.util.module_from_spec(spec)
spec.loader.exec_module(discover)
symbols = subprocess.check_output([os.environ.get("WANI_LLVM_NM", "llvm-nm-18"), "--defined-only", "--extern-only", "--format=posix",
                                   str(sdk / "guest.bc")], text=True)
names = {fields[0] for line in symbols.splitlines() if len(fields := line.split()) >= 2 and fields[1] == "T"}
policy = json.loads((root / "sdk/pe/policy.json").read_text())
modules = re.findall(r'WANI_MODULE\("([^"]+)"', (root / "guest/modules.inc").read_text())
catalog = discover.exports(wine, names,
                           [name.removesuffix(".dll") for name in modules],
                           policy.get("execution_conventions"), policy.get("implementation_targets"),
                           {name: value for name, value in policy.get("execution_exports", {}).items() if name in names})
catalog = {key: dict(entry, bindings=[dict(binding, architectures=[64]) for binding in entry["bindings"]
                                      if 64 in binding["architectures"]])
           for key, entry in catalog.items() if key in names and any(64 in b["architectures"] for b in entry["bindings"])}
linkage_spec = importlib.util.spec_from_file_location("native_linkage", root / "sdk/native-linkage.py")
linkage = importlib.util.module_from_spec(linkage_spec)
linkage_spec.loader.exec_module(linkage)
headers = "\n".join((root / "src/common" / name).read_text()
                    for name in ("guest_abi.h", "registry_service.h"))
allowed = set(re.findall(r'WANI_SERVICE\("\w+"\) \w+ (wani_\w+)\(', headers))
allowed.update({"wani_native_tls_base", "wani_native_current_teb", "wani_native_pe_enabled",
                "wani_native_module", "wani_sdk_address", "wani_native_thread_notifications", "wani_native_seh",
                "wani_native_raise_exception", "wani_native_raise_status", "wani_native_capture_context",
                "wani_native_lookup_function", "wani_native_virtual_unwind", "wani_native_unwind", "__chkstk", "___chkstk_ms", "_tls_index"})
missing = linkage.link_dependencies(sdk / "guest.bc", allowed, os.environ.get("WANI_LLVM_DIS", "llvm-dis-18"))
unavailable = [dict(entry, reason="Unresolved dependencies: " + ", ".join(sorted(missing[key])))
               for key, entry in catalog.items() if missing.get(key)]
catalog = {key: entry for key, entry in catalog.items() if not missing.get(key)}
pe_names = {entry["name"] for entry in catalog.values()}
compiler = os.environ.get("WANI_CLANG", "clang-18")
flags = [compiler, "--target=x86_64-w64-windows-gnu", "-fsyntax-only", "-ffreestanding", "-fshort-wchar",
         "-nostdlibinc", "-D_WIN32", "-D_WIN64", "-DWANI_GUEST", "-DWIN32_LEAN_AND_MEAN", "-DCOM_NO_WINDOWS_H"]
for include in (sdk / "generated/include/msvcrt", sdk / "generated/include", root / "guest", root / "src"):
    flags += ["-I", str(include)]
ast = json.loads(subprocess.check_output(flags + ["-Xclang", "-ast-dump=json", str(root / "sdk/pe/api.h")], text=True))
public = discover.Types(ast, 64, 32).functions.keys()
names = pe_names | {name for name in names & public if not missing.get(name)}
(sdk / "native-symbols.txt").write_text("\n".join(sorted(names)) + "\n")
identity = (sdk / "native-identity.txt").read_text().strip()
(sdk / "native-capabilities.json").write_text(json.dumps({
    "schema": 1, "backend": "native-pe", "address_bits": 64, "c_abi": "llp64", "sdk_identity": identity,
    "modules": modules, "exports": list(catalog.values()), "sdk_exports": sorted(names), "unavailable": unavailable,
    "limitations": ["direct-syscall", "cxx-unwind"]}, indent=2) + "\n")
lines = ['/* Generated from the pinned Wine specifications. */', '#include <stdint.h>',
         'const char* wani_native_sdk_identity(void) { return "' + identity + '"; }']
for name in sorted(pe_names):
    lines.append(f'extern void {name}(void);')
loader_exports = {"LdrLoadDll": "wani_native_ldr_load", "LdrGetDllHandle": "wani_native_ldr_get",
                  "LdrGetProcedureAddress": "wani_native_ldr_proc", "LdrUnloadDll": "wani_native_ldr_unload"}
for name in loader_exports.values():
    lines.append(f'extern void {name}(void);')
lines += ['typedef struct { const char* module; const char* name; unsigned ordinal; uintptr_t address; } NativeExport;',
          'const NativeExport wani_native_exports[] = {']
for entry in catalog.values():
    for binding in entry["bindings"]:
        if 64 in binding["architectures"]:
            lines.append('    {"%s", "%s", %d, (uintptr_t)&%s},' %
                         (binding["library"], binding["name"], binding.get("ordinal", 0), entry["name"]))
            if binding["library"] == "ntdll.dll" and binding["name"].startswith("Nt"):
                lines.append('    {"ntdll.dll", "Zw%s", 0, (uintptr_t)&%s},' %
                             (binding["name"][2:], entry["name"]))
for name, target in loader_exports.items():
    lines.append(f'    {{"ntdll.dll", "{name}", 0, (uintptr_t)&{target}}},')
lines += ['    {0, 0, 0, 0}', '};',
          'const char* const wani_native_modules[] = {' + ', '.join(f'"{name}"' for name in modules) + ', 0};',
          'typedef struct { const char* contract; const char* module; } NativeApiSet;',
          'const NativeApiSet wani_native_api_sets[] = {']
for contract, module in sorted(discover.api_sets(wine).items()):
    lines.append(f'    {{"{contract}", "{module}"}},')
lines += ['    {0, 0}', '};',
          'uintptr_t wani_sdk_address(const char* library, const char* name) {',
          '    for (const NativeExport* e = wani_native_exports; e->module; ++e) {',
          '        const char *a = library, *b = e->module;',
          '        while (*a && *a == *b) { ++a; ++b; }',
          '        if (*a != *b) continue;',
          '        a = name; b = e->name;',
          '        while (*a && *a == *b) { ++a; ++b; }',
          '        if (*a == *b) return e->address;',
          '    }', '    return 0;', '}']
(sdk / "native-exports.c").write_text("\n".join(lines) + "\n")
(sdk / "native-public.txt").write_text(",".join(sorted(names)) + ",wani_native_exports,wani_native_api_sets,wani_native_modules")
