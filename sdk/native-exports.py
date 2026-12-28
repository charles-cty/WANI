# SPDX-License-Identifier: Apache-2.0
"""Build the native PE module catalog from the pinned Wine specifications."""
import importlib.util
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True

root = Path(__file__).resolve().parents[1]
sdk = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("pe_discover", root / "sdk/pe/discover.py")
discover = importlib.util.module_from_spec(spec)
spec.loader.exec_module(discover)
names = set()
for path in (root / "sdk/native.def", root / "sdk/native-pe.def"):
    names.update(line.strip() for line in path.read_text().splitlines()
                 if line.strip() and line.strip() != "EXPORTS")
symbols = subprocess.check_output(["llvm-nm-18", "--defined-only", "--format=posix",
                                   str(sdk / "guest.bc")], text=True)
defined = {line.split()[0] for line in symbols.splitlines() if len(line.split()) >= 2}
if missing := names - defined:
    sys.exit(f"Missing native PE implementations: {sorted(missing)}")
modules = re.findall(r'WANI_MODULE\("([^"]+)"', (root / "guest/modules.inc").read_text())
catalog = discover.exports(root / "third_party/wine", names,
                           [name.removesuffix(".dll") for name in modules])
lines = ['/* Generated from the pinned Wine specifications. */', '#include <stdint.h>']
for name in sorted(names):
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
for contract, module in sorted(discover.api_sets(root / "third_party/wine").items()):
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
