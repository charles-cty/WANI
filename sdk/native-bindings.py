# SPDX-License-Identifier: Apache-2.0
"""Generate the native PAL import library and typed service entry points."""
from pathlib import Path
import re
import sys

root = Path(__file__).resolve().parents[1]
sdk = Path(sys.argv[1])
headers = "\n".join((root / "src/common" / name).read_text()
                    for name in ("guest_abi.h", "registry_service.h"))
declarations = re.findall(r'WANI_SERVICE\("(\w+)"\) (\w+) (wani_\w+)\(([^)]*)\);', headers)
services = set(re.findall(r"^WANI_PAL\((\w+),", (root / "src/worker/services.inc").read_text(), re.M))
exports = {symbol for _, _, symbol, _ in declarations}
exports.update({"wani_native_tls_base", "wani_native_current_teb", "wani_native_pe_enabled",
                "wani_native_module", "wani_native_thread_notifications", "wani_native_seh", "wani_native_exception_handler",
                "wani_native_raise_exception", "wani_native_raise_record", "wani_native_raise_status", "wani_native_capture_context",
                "wani_native_lookup_function", "wani_native_virtual_unwind", "wani_native_unwind",
                "wani_native_ldr_load", "wani_native_ldr_get", "wani_native_ldr_proc", "wani_native_ldr_unload",
                "wani_native_ldr_disable", "wani_native_continue", "wani_run_pe",
                "wani_native_thread_environment", "wani_native_set_thread_environment", "wani_native_shutdown_process"})
(sdk / "native-pal.def").write_text("LIBRARY wani-pal.dll\nEXPORTS\n" + "\n".join(sorted(exports)) + "\n")
with (sdk / "native-bindings.inc").open("w") as output:
    for name, result, symbol, params in declarations:
        if name not in services:
            continue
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
