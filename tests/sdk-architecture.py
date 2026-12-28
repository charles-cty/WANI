# SPDX-License-Identifier: Apache-2.0
"""Check source parity, native dependency closure and SDK identity."""
import argparse
import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile
import sys

sys.dont_write_bytecode = True


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generated", type=Path, required=True)
    parser.add_argument("--clang", default=shutil.which("clang-18") or "clang")
    parser.add_argument("--disassembler", default=shutil.which("llvm-dis-18") or "llvm-dis")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    plan = module("plan", root / "sdk/build-plan.py")
    linkage = module("linkage", root / "sdk/native-linkage.py")
    identity = module("identity", root / "sdk/native-identity.py")
    plans = {backend: plan.units(root, args.generated, backend) for backend in ("wasm32", "wasm64", "native64")}
    for backend, units in plans.items():
        names = [unit["name"] for unit in units]
        assert len(names) == len(set(names)), backend
        assert all(Path(unit["source"]).is_file() for unit in units), backend
    wasm = {unit["name"] for unit in plans["wasm64"]}
    native = {unit["name"] for unit in plans["native64"]}
    assert native - wasm == {"native-exceptions"} and wasm - native == {"wasm-runtime"}
    for units in plans.values():
        assert all(unit.replace("/", "-").removesuffix(".c") in {u["name"] for u in units}
                   for unit in (root / "sdk/crt-sources.txt").read_text().splitlines())
    with tempfile.TemporaryDirectory(prefix="wani-sdk-check-") as directory:
        temporary = Path(directory)
        source = temporary / "dependency.c"
        source.write_text('''extern int missing(void);
extern int platform(void);
static int (*callback)(void) = missing;
int broken(void) { return callback(); }
int good(void) { return platform(); }
const char* text(void) { return "literal@not_a_dependency"; }
''')
        bitcode = temporary / "dependency.bc"
        subprocess.run([args.clang, "-emit-llvm", "-O0", "-c", str(source), "-o", str(bitcode)], check=True)
        dependencies = linkage.link_dependencies(bitcode, {"platform"}, args.disassembler)
        assert dependencies["broken"] == {"missing"}
        assert not dependencies["good"] and not dependencies["text"]
        (temporary / "guest").mkdir()
        header = temporary / "guest/test.h"
        header.write_bytes(b"one\r\n")
        first = identity.identity(temporary)
        header.write_bytes(b"one\n")
        assert identity.identity(temporary) == first
        header.write_bytes(b"two\n")
        assert identity.identity(temporary) != first
    print("SDK source parity, dependency and identity checks passed.")


if __name__ == "__main__":
    main()
