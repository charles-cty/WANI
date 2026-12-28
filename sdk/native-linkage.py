# SPDX-License-Identifier: Apache-2.0
"""Classify native SDK functions by their complete link dependencies."""
import re
import subprocess


def link_dependencies(bitcode, allowed, disassembler="llvm-dis-18"):
    ir = subprocess.check_output([disassembler, str(bitcode), "-o", "-"], text=True)
    symbol = r'@(?:"([^"\n]+)"|([A-Za-z0-9_.$-]+))'

    def references(text):
        return {a or b for a, b in re.findall(symbol, re.sub(r'c"(?:\\.|[^"\\])*"', "", text))}

    dependencies = {}
    current = None
    for line in ir.splitlines():
        if line.startswith("define "):
            current = next(iter(references(line.split("(", 1)[0])))
            dependencies[current] = references(line) - {current}
        elif current is not None:
            dependencies[current].update(references(line) - {current})
            if line == "}":
                current = None
        elif line.startswith("@") and " = " in line and " external " not in line:
            name = next(iter(references(line.split(" = ", 1)[0])))
            dependencies[name] = references(line) - {name}
    assembly = "\n".join(line for line in ir.splitlines() if line.startswith("module asm "))
    assembly_names = set(re.findall(r'\.globl ([A-Za-z0-9_.$]+)', assembly))
    declared = set()
    for line in ir.splitlines():
        if line.startswith("declare "):
            declared.update(references(line))
    assembly_references = {name for name in dependencies.keys() | declared
                           if re.search(r'(?<![A-Za-z0-9_.$])' + re.escape(name) + r'(?![A-Za-z0-9_.$])', assembly)}
    for name in assembly_names:
        dependencies[name] = assembly_references - {name}
    bitcode.with_name("native-assembly.txt").write_text(",".join(sorted(assembly_references | assembly_names)))
    missing = {name: {ref for ref in refs if ref not in dependencies and ref not in allowed
                     and not ref.startswith("llvm.")}
               for name, refs in dependencies.items()}
    changed = True
    while changed:
        changed = False
        for name, refs in dependencies.items():
            reasons = set(missing[name])
            for ref in refs:
                reasons.update(missing.get(ref, ()))
            if reasons != missing[name]:
                missing[name] = reasons
                changed = True
    return missing
