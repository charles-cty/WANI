#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Embed the selected Wine NLS files in the guest SDK."""

import argparse
from pathlib import Path


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("nls_directory", type=Path)
parser.add_argument("output", type=Path)
args = parser.parse_args()

tables = ("locale", "l_intl", "sortdefault", "c_1252", "c_437", "c_936", "c_20127",
          "normnfc", "normnfd", "normnfkc", "normnfkd", "normidna")
with args.output.open("w", encoding="ascii", newline="\n") as output:
    output.write("/* Generated from the pinned Wine NLS files. */\n")
    for name in tables:
        if name == "sortdefault":
            output.write("#ifdef WANI_NATIVE_PE\n")
        data = (args.nls_directory / f"{name}.nls").read_bytes()
        output.write(f"static const BYTE {name}_data[] = {{\n")
        for offset in range(0, len(data), 20):
            output.write("    " + ", ".join(f"0x{byte:02x}" for byte in data[offset:offset + 20]) + ",\n")
        output.write("};\n")
        if name == "sortdefault":
            output.write("#endif\n")
