# SPDX-License-Identifier: Apache-2.0
"""Check the native SDK imports and emit typed C entry points for the shared PAL."""
from pathlib import Path
import re
import os
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
sdk = Path(sys.argv[1])
headers = "\n".join((root / "src/common" / name).read_text()
                    for name in ("guest_abi.h", "registry_service.h"))
declarations = re.findall(r'WANI_SERVICE\("(\w+)"\) (\w+) (wani_\w+)\(([^)]*)\);', headers)
services = set(re.findall(r"^WANI_PAL\((\w+),", (root / "src/worker/services.inc").read_text(), re.M))
functions = {symbol for _, _, symbol, _ in declarations}
helpers = {"wani_native_tls_base", "wani_native_current_teb", "wani_native_pe_enabled", "wani_native_module", "__chkstk", "_tls_index", "_wcsicmp", "_wcsnicmp", "memcmp", "memcpy", "memmove",
           "memset", "strlen", "wcscpy", "wcslen"}
helpers.update({"wani_native_capture_context", "wani_native_lookup_function", "wani_native_virtual_unwind", "wani_native_unwind", "wani_native_thread_notifications", "wani_native_seh", "wani_native_raise_exception", "wani_native_raise_status"})
helpers.update({"wani_native_ldr_load", "wani_native_ldr_get", "wani_native_ldr_proc", "wani_native_ldr_unload"})
undefined = subprocess.check_output([os.environ.get("WANI_LLVM_NM", "llvm-nm-18"), "--undefined-only", sdk / "win32.obj"], text=True)
unexpected = set(re.findall(r" U (\S+)", undefined)) - functions - helpers
if unexpected:
    sys.exit(f"Unresolved SDK calls outside the PAL: {sorted(unexpected)}")

with (sdk / "native-bindings.inc").open("w") as output:
    for name, result, symbol, params in declarations:
        if name not in services:
            continue  # Thread lifecycle and process cleanup belong to the execution target.
        services.remove(name)
        args = [] if params == "void" else [p.split()[-1] for p in params.split(",")]
        call = ", ".join([f"wani::worker::pal::{name}", *args])
        output.write(f'extern "C" {result} {symbol}({params})\n{{\n')
        if result == "void":
            output.write(f"    invoke({call});\n    __fastfail(7);\n")
        else:
            output.write(f"    return invoke({call});\n")
        output.write("}\n")
if services:
    sys.exit(f"Missing PAL declarations: {sorted(services)}")
