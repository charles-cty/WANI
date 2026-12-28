# SPDX-License-Identifier: Apache-2.0
"""Check shared source plans, native package identity and real PE DLL delivery."""
import argparse
import importlib.util
from pathlib import Path
import struct
import sys
import tempfile

sys.dont_write_bytecode = True


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generated", type=Path, required=True)
    parser.add_argument("--clang")
    parser.add_argument("--disassembler")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    plan = module("plan", root / "sdk/build-plan.py")
    identity = module("identity", root / "sdk/native-identity.py")
    plans = {backend: plan.units(root, args.generated, backend) for backend in ("wasm32", "wasm64", "native64")}
    for backend, units in plans.items():
        names = [unit["name"] for unit in units]
        assert len(names) == len(set(names)), backend
        assert all(Path(unit["source"]).is_file() for unit in units), backend
        assert all(unit.replace("/", "-").removesuffix(".c") in set(names)
                   for unit in (root / "sdk/crt-sources.txt").read_text().splitlines())
    wasm = {unit["name"] for unit in plans["wasm64"]}
    native = {unit["name"] for unit in plans["native64"]}
    assert native - wasm == {"native-exceptions", "native-loader"}
    assert wasm - native == {"wasm-runtime", "rtl-strings"}
    sdk = args.generated.parent
    for name in ("ntdll", "kernelbase", "kernel32", "ucrtbase", "msvcrt", "vcruntime140"):
        data = (sdk / "wine" / (name + ".dll")).read_bytes()
        assert data[:2] == b"MZ", name
        offset = struct.unpack_from("<I", data, 60)[0]
        assert data[offset:offset + 4] == b"PE\0\0", name
        assert struct.unpack_from("<H", data, offset + 4)[0] == 0x8664, name
        assert all(struct.unpack_from("<II", data, offset + 24 + 112)), name
    assert not (sdk / "native-capabilities.json").exists()
    assert not (sdk / "native-exports.c").exists()
    with tempfile.TemporaryDirectory(prefix="wani-sdk-check-") as directory:
        temporary = Path(directory)
        (temporary / "guest").mkdir()
        header = temporary / "guest/test.h"
        header.write_bytes(b"one\r\n")
        first = identity.identity(temporary)
        header.write_bytes(b"one\n")
        assert identity.identity(temporary) == first
        header.write_bytes(b"two\n")
        assert identity.identity(temporary) != first
    assert identity.identity(root) == (sdk / "native-identity.txt").read_text().strip()
    print("SDK source parity, Wine PE package and identity checks passed.")


if __name__ == "__main__":
    main()
