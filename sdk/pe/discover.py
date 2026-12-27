#!/usr/bin/env python3
"""Build PE ABI data from public declarations, DLL exports and SDK symbols.

This tool emits JSON data. Zig translates the C header and instantiates typed
calls from that data; this tool does not emit source code.
"""

import argparse
import copy
import hashlib
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PE_MANIFEST_SCHEMA_VERSION = 1


def run(arguments):
    completed = subprocess.run(
        arguments, check=False, capture_output=True, text=True, encoding="utf-8"
    )
    if completed.returncode:
        raise RuntimeError(f"Command failed: {arguments!r}\n{completed.stderr}")
    return completed.stdout


def write_data(path, contents):
    path.write_text(contents, encoding="utf-8", newline="\n")


class Types:
    def __init__(self, ast, bits, long_bits=None):
        self.bits = bits
        self.long_bits = bits if long_bits is None else long_bits
        self.aliases = {}
        self.records = {}
        self.enums = set()
        self.functions = {}
        self.layouts = {}
        self.other = None
        self.visit(ast)

    def visit(self, node):
        kind = node.get("kind")
        name = node.get("name")
        if kind == "TypedefDecl" and name:
            self.aliases[name] = node["type"]["qualType"]
        elif kind == "RecordDecl" and name and node.get("completeDefinition"):
            self.records[node["tagUsed"] + " " + name] = node
        elif kind == "EnumDecl" and name:
            self.enums.add("enum " + name)
        elif kind == "FunctionDecl" and name:
            self.functions[name] = node
        for child in node.get("inner", []):
            self.visit(child)

    def resolve(self, spelling):
        spelling = re.sub(r"\b(const|volatile|restrict)\b", "", spelling)
        spelling = " ".join(spelling.split())
        seen = set()
        while spelling in self.aliases and spelling not in seen:
            seen.add(spelling)
            spelling = self.aliases[spelling]
            spelling = re.sub(r"\b(const|volatile|restrict)\b", "", spelling)
            spelling = " ".join(spelling.split())
        return spelling

    def scalar(self, spelling):
        spelling = re.sub(r"\b(const|volatile|restrict)\b", "", spelling).strip()
        if spelling in {"HANDLE", "HKEY"}:
            return "handle"
        resolved = self.resolve(spelling)
        alias = spelling
        while alias in self.aliases:
            if alias in {
                "SIZE_T",
                "SSIZE_T",
                "ULONG_PTR",
                "LONG_PTR",
                "DWORD_PTR",
                "UINT_PTR",
                "INT_PTR",
                "size_t",
                "intptr_t",
                "uintptr_t",
                "ptrdiff_t",
            }:
                return "size"
            alias = self.aliases[alias]
        if "(*" in resolved or "(*)" in resolved or "(* " in resolved:
            return "callback"
        if resolved.endswith("*"):
            return "pointer"
        if resolved == "void":
            return "void"
        if resolved in {"float", "double", "long double"}:
            return {"float": "f32", "double": "f64"}.get(resolved, "aggregate")
        if resolved in {"long", "unsigned long"}:
            return "u64" if self.long_bits == 64 else "u32"
        if resolved in {
            "long long",
            "unsigned long long",
            "long long int",
            "unsigned long long int",
        }:
            return "u64"
        if resolved.startswith("enum ") or resolved in {
            "char",
            "signed char",
            "unsigned char",
            "short",
            "unsigned short",
            "int",
            "unsigned int",
            "short int",
            "unsigned short int",
            "_Bool",
        }:
            return "u32"
        if resolved in {"union _LARGE_INTEGER", "union _ULARGE_INTEGER"}:
            return "u64"
        return "aggregate"

    def shared(self, spelling, seen=None):
        """Whether a pointee has the same representation at both PE widths."""
        seen = set() if seen is None else seen
        resolved = self.resolve(spelling)
        if resolved in seen:
            return False
        if self.scalar(spelling) in {"pointer", "handle", "callback", "size"}:
            return False
        array = re.fullmatch(r"(.+)\[(\d+)\]", resolved)
        if array:
            return self.shared(array[1].strip(), seen)
        record = self.records.get(resolved)
        if record:
            if (
                self.layouts.get(resolved) != self.other.layouts.get(resolved)
                or resolved not in self.layouts
            ):
                return False
            if resolved in {"union _LARGE_INTEGER", "union _ULARGE_INTEGER"}:
                return True
            return all(
                self.shared(n["type"]["qualType"], seen | {resolved})
                for n in record.get("inner", [])
                if n["kind"] == "FieldDecl"
            )
        return self.scalar(spelling) != "aggregate" and self.scalar(
            spelling
        ) == self.other.scalar(spelling)

    def parameter(self, spelling):
        kind = self.scalar(spelling)
        plan = "direct"
        if kind == "handle":
            plan = "handle"
        elif kind == "size" and not self.resolve(spelling).startswith("unsigned"):
            plan = "signed_size"
        elif kind == "pointer":
            pointee = self.resolve(spelling)[:-1].strip()
            resolved = self.resolve(pointee)
            # Stream records have SDK-owned ADDRESS32 placement and opaque identity.
            if resolved in {"struct _iobuf", "struct __iobuf"}:
                return kind, "direct"
            if resolved == "struct _SECURITY_ATTRIBUTES":
                plan = "security"
            elif resolved == "struct _OVERLAPPED":
                plan = "overlapped"
            elif self.scalar(pointee) in {"pointer", "handle", "size"}:
                plan = "handle_word" if self.scalar(pointee) == "handle" else "word"
                if self.scalar(pointee) == "pointer":
                    nested = self.resolve(pointee)[:-1].strip()
                    if self.resolve(nested) != "void" and not self.shared(nested):
                        return kind, "layout"
                expanded = spelling
                while expanded in self.aliases:
                    expanded = self.aliases[expanded]
                outer = expanded.rsplit("*", 1)[0].strip()
                if outer.endswith(" const") or (
                    "*" not in outer and outer.startswith("const ")
                ):
                    plan += "_input"
            elif not self.shared(pointee) and resolved != "void":
                plan = "layout"
        return kind, plan

    def contains_callback(self, spelling, seen=None):
        seen = set() if seen is None else seen
        resolved = self.resolve(spelling)
        if resolved in seen:
            return False
        if self.scalar(spelling) == "callback":
            return True
        if resolved.endswith("*"):
            return self.contains_callback(resolved[:-1].strip(), seen | {resolved})
        record = self.records.get(resolved)
        if record:
            return any(
                self.contains_callback(n["type"]["qualType"], seen | {resolved})
                for n in record.get("inner", [])
                if n["kind"] == "FieldDecl"
            )
        return False


def exports(
    wine,
    symbols,
    modules,
    execution_conventions=None,
    implementation_targets=None,
    execution_exports=None,
):
    result = {}
    for module in modules:
        library = module + ".dll"
        specification = run(
            ["git", "-C", str(wine), "show", f"HEAD:dlls/{module}/{module}.spec"]
        )
        for line in specification.splitlines():
            stub = re.fullmatch(r"\s*(@|\d+)\s+stub\s+(\w+)\s*", line)
            if stub and stub[2] in (execution_conventions or {}):
                name = stub[2]
                binding = {"library": library, "name": name, "architectures": [32, 64]}
                if stub[1] != "@":
                    binding["ordinal"] = int(stub[1])
                item = result.setdefault(
                    name,
                    {"name": name, "bindings": [], "convention": execution_conventions[name]},
                )
                item["bindings"].append(binding)
                continue
            match = re.match(
                r"\s*(@|\d+)\s+(stdcall|cdecl|varargs)\s+((?:-\S+\s+)*)([^\s(]+)\s*\(([^)]*)\)(?:\s+(\S+))?",
                line,
            )
            if not match or "-private" in match[3] or "-noname" in match[3]:
                continue
            architectures = [32, 64]
            restriction = re.search(r"-arch=(\S+)", match[3])
            if restriction:
                options = restriction[1].split(",")
                architectures = []
                for bits, names in [(32, {"i386", "win32"}), (64, {"x86_64", "win64"})]:
                    positives = {name for name in options if not name.startswith("!")}
                    negatives = {name[1:] for name in options if name.startswith("!")}
                    if (not positives or positives & names) and not negatives & names:
                        architectures.append(bits)
            if not architectures:
                continue
            name = match[4]
            target = match[6] or name
            if "." in target:
                host, forwarded = target.rsplit(".", 1)
                if host.lower() in modules:
                    target = forwarded
            target = (implementation_targets or {}).get(target, target)
            if target not in symbols and name not in symbols:
                continue
            # WANI can replace a Wine internal forwarding target with a public
            # implementation. Prefer that symbol when both definitions exist.
            key = name if name in symbols else target
            item = result.setdefault(
                key, {"name": key, "bindings": [], "convention": match[2]}
            )
            binding = {"library": library, "name": name, "architectures": architectures}
            if match[1] != "@":
                binding["ordinal"] = int(match[1])
            if binding not in item["bindings"]:
                item["bindings"].append(binding)
    for name, declaration in (execution_exports or {}).items():
        if name not in symbols or name in result:
            raise ValueError(f"Invalid explicit execution export: {name}")
        result[name] = {
            "name": name,
            "convention": declaration["convention"],
            "bindings": [{"library": library, "name": name, "architectures": [32, 64]}
                         for library in declaration["libraries"]],
        }
    return result


def api_sets(wine):
    specification = run(["git", "-C", str(wine), "show", "HEAD:dlls/apisetschema/apisetschema.spec"])
    result = {}
    for line in specification.splitlines():
        match = re.fullmatch(r"apiset ([a-z0-9-]+) = ([a-z0-9_.-]+)", line.strip())
        if not match:
            continue
        # Namespace v6 hashes the contract prefix before its final version component.
        contract = match[1].rsplit("-", 1)[0]
        if contract in result and result[contract] != match[2]:
            raise ValueError(f"Conflicting API-set hosts: {contract}")
        result[contract] = match[2]
    return result


def check_coverage(native, exports, unavailable):
    """Require a PE binding or a diagnostic for each SDK name and width."""

    def keys(entries):
        return {
            (binding["library"], binding["name"], bits)
            for item in entries
            for binding in item["bindings"]
            for bits in binding["architectures"]
        }

    available = keys(exports)
    rejected = keys(item for item in unavailable if item.get("reason"))
    if conflict := available & rejected:
        raise ValueError(f"Contradictory PE bindings: {sorted(conflict)}")
    if missing := keys(native) - available - rejected:
        raise ValueError(f"Unclassified native SDK bindings: {sorted(missing)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--wine", required=True, type=Path)
    parser.add_argument("--generated", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--base", required=True, type=Path)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--nm", default="llvm-nm")
    parser.add_argument("--zig", default="zig")
    parser.add_argument("--linker", default="wasm-ld")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--address-bits", type=int, choices=[32, 64], required=True)
    parser.add_argument("--c-abi", choices=["wasm", "llp64"], default="wasm")
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[2]
    args.output.mkdir(parents=True, exist_ok=True)
    symbols = set()
    for line in run(
        [
            args.nm,
            "--defined-only",
            "--extern-only",
            "--format=posix",
            str(args.archive),
        ]
    ).splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[1] == "T":
            symbols.add(fields[0])
    base = json.loads(args.base.read_text(encoding="utf-8-sig"))
    policy = json.loads((source / "sdk/pe/policy.json").read_text(encoding="utf-8"))
    local_names = {item["name"] for item in base["exports"] if item["behavior"] == "local"}
    # PE-only adapters use executor callbacks instead of native SDK symbols.
    pe_only = set(policy["pe_only"])
    if not pe_only <= {
        item["name"] for item in base["exports"] if item["behavior"] == "sdk"
    }:
        raise ValueError("Each PE-only export needs an explicit SDK adapter")
    modules = base.pop("modules")
    if len(set(modules)) != len(modules) or any(
        not re.fullmatch(r"[a-z0-9_]+[.]dll", name) for name in modules
    ):
        raise ValueError("Invalid SDK module registry")
    candidates = exports(
        args.wine,
        symbols | local_names | pe_only,
        [name.removesuffix(".dll") for name in modules],
        policy.get("execution_conventions"),
        policy.get("implementation_targets"),
        policy.get("execution_exports"),
    )
    includes = [
        args.generated / "include/msvcrt",
        args.generated / "include",
        source / "guest",
        source / "src",
    ]
    flags = [
        "-ffreestanding",
        "-nostdlibinc",
        "-fshort-wchar",
        "-D_WIN32",
        "-DWIN32_LEAN_AND_MEAN",
        "-DCOM_NO_WINDOWS_H",
    ]
    for directory in includes:
        flags += ["-I", str(directory)]
    declarations = {}
    for bits in [32, 64]:
        width_flags = flags + (["-D_WIN64"] if bits == 64 else [])
        if bits == 64 and args.c_abi == "llp64":
            width_flags += ["-Xclang", "-target-abi", "-Xclang", "llp64"]
        ast = json.loads(
            run(
                [
                    args.clang,
                    "-target",
                    f"wasm{bits}-unknown-unknown",
                    *width_flags,
                    "-Xclang",
                    "-ast-dump=json",
                    "-fsyntax-only",
                    str(source / "sdk/pe/api.h"),
                ]
            )
        )
        declarations[bits] = Types(ast, bits, 32 if args.c_abi == "llp64" else bits)
        layouts = run(
            [
                args.clang,
                "-target",
                f"wasm{bits}-unknown-unknown",
                *width_flags,
                "-Xclang",
                "-fdump-record-layouts-complete",
                "-Xclang",
                "-fdump-record-layouts-simple",
                "-fsyntax-only",
                str(source / "sdk/pe/api.h"),
            ]
        )
        for match in re.finditer(
            r"Type: ([^\n]+)\n\nLayout: <ASTRecordLayout\n  Size:(\d+)\n  DataSize:\d+\n  Alignment:(\d+)\n  FieldOffsets: \[([^]]*)\]>",
            layouts,
        ):
            declarations[bits].layouts[match[1]] = (match[2], match[3], match[4])
    declarations[32].other = declarations[64]
    declarations[64].other = declarations[32]
    # C translation is performed by the compiler, with the SDK's exact target.
    translate_flags = [
        flag
        for flag in flags
        if flag not in {"-ffreestanding", "-nostdlibinc", "-fshort-wchar"}
    ]
    translated = run(
        [
            args.zig,
            "translate-c",
            "-target",
            "wasm64-windows-gnu"
            if args.c_abi == "llp64"
            else f"wasm{args.address_bits}-freestanding",
            "-DWANI_PE_TRANSLATE_TYPES",
            *translate_flags,
            *(["-D_WIN64"] if args.address_bits == 64 else []),
            "-cflags",
            "-ffreestanding",
            "-fshort-wchar",
            "--",
            str(source / "sdk/pe/api.h"),
        ]
    )
    write_data(args.output / "pe-types.zig", translated)
    base_names = {item["name"] for item in base["exports"]}
    inventory = []
    automatic = []
    native = []
    for name, item in sorted(candidates.items()):
        node = declarations[64].functions.get(name)
        if not node:
            if name in base_names:
                if name in local_names:
                    continue
                raise ValueError(f"Explicit adapter has no public declaration: {name}")
            inventory.append(
                {**item, "reason": "The public SDK headers have no declaration."}
            )
            continue
        if name not in pe_only and (name not in local_names or name in symbols):
            native.append(item)
        if name in base_names:
            continue
        signature = node["type"]["qualType"]
        return_spelling = signature.split("(", 1)[0].strip()
        result = declarations[64].scalar(return_spelling)
        parameters = [
            n["type"]["qualType"]
            for n in node.get("inner", [])
            if n["kind"] == "ParmVarDecl"
        ]
        kinds = [declarations[64].parameter(p)[0] for p in parameters]
        plans = [declarations[64].parameter(p)[1] for p in parameters]
        if name.startswith("Reg"):
            plans = ["registry_handle_out" if parameter in {"PHKEY", "HKEY *"}
                     else plan for parameter, plan in zip(parameters, plans)]
        if name in {"NtOpenKey", "NtOpenKeyEx", "NtCreateKey", "NtQueryValueKey",
                    "NtSetValueKey", "NtDeleteValueKey", "NtDuplicateToken",
                    "NtCreateIoCompletion", "NtCreateWaitCompletionPacket", "NtCreateSemaphore",
                    "NtOpenSemaphore", "NtOpenDirectoryObject", "NtOpenSection", "NtOpenThread", "NtQueryLicenseValue",
                    "NtConnectPort"}:
            layouts = {"struct _OBJECT_ATTRIBUTES": "registry_attributes",
                       "struct _UNICODE_STRING": "registry_unicode"}
            declarations64 = declarations[64]
            for index, parameter in enumerate(parameters):
                spelling = declarations64.resolve(parameter)
                if spelling.endswith("*"):
                    pointee = declarations64.resolve(spelling[:-1].strip())
                    plans[index] = layouts.get(pointee, plans[index])
        if name == "NtOpenThread":
            plans[3] = "client_id"
        if name == "NtQuerySecurityAttributesToken":
            # The guest reports no matching attributes without reading names.
            plans[1] = "direct"
        reason = None
        if name in policy["execution"]:
            reason = policy["execution"][name]
        elif item["convention"] == "varargs" or node.get("variadic"):
            reason = "A variadic call requires a guest va_list adapter."
        elif any(
            re.search(r"\b(?:va_list|__va_list|__builtin_va_list|__ms_va_list)\b", p)
            for p in parameters
        ):
            reason = "A Windows va_list requires an explicit guest argument adapter."
        elif result in {"aggregate", "callback", "f32", "f64"} or any(
            k in {"aggregate", "callback", "f32", "f64"} for k in kinds
        ):
            reason = "The signature requires an aggregate, floating-point or callback adapter."
        elif len(kinds) > 16:
            reason = (
                "The signature exceeds the PE execution context's 16 argument limit."
            )
        elif any(declarations[64].contains_callback(p) for p in parameters):
            reason = "The parameter contains a guest callback address."
        if reason:
            inventory.append({**item, "signature": signature, "reason": reason})
            continue
        entry = {
            **item,
            "result": result,
            "behavior": "sdk",
            "parameters": kinds,
            "plans": plans,
            "signature": signature,
            "supported32": "layout" not in plans and name not in policy["pe32"],
        }
        entry["restriction32"] = policy["pe32"].get(
            name,
            "A non-null parameter requires a PE32 layout adapter."
            if "layout" in plans
            else "",
        )
        entry["return_status"] = (
            "b"
            if return_spelling in {"BOOL", "BOOLEAN"}
            else "n"
            if return_spelling == "NTSTATUS"
            else "e"
            if name.startswith("Reg") and return_spelling == "LSTATUS"
            else "v"
        )
        if result == "pointer":
            pointee = declarations[64].resolve(return_spelling)[:-1].strip()
            resolved = declarations[64].resolve(pointee)
            if resolved not in {"void", "struct _iobuf", "struct __iobuf"} and not declarations[64].shared(pointee):
                entry["supported32"] = False
                entry["restriction32"] = (
                    "The returned pointer addresses an SDK structure with a different PE32 layout."
                )
                entry["return_layout32"] = True
        automatic.append(entry)
    # Static archives can contain functions whose transitive dependencies have
    # no SDK implementation. Test link closure before publishing an entry.
    with tempfile.TemporaryDirectory(prefix="pe-link-", dir=args.output) as temporary:
        provided = Path(temporary) / "bridge-symbols.txt"
        write_data(provided, "wani_sdk_address\nwani_pe_find_export\n")

        def check_link(entry):
            output = Path(temporary) / (entry["name"] + ".wasm")
            completed = subprocess.run(
                [
                    args.linker,
                    "-m",
                    f"wasm{args.address_bits}",
                    "--no-entry",
                    "--shared-memory",
                    "--max-memory=268500992"
                    if args.address_bits == 64
                    else "--max-memory=268435456",
                    "--error-limit=0",
                    "--allow-undefined-file=" + str(provided),
                    "--export=" + entry["name"],
                    str(args.archive),
                    "-o",
                    str(output),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            if completed.returncode:
                missing = sorted(
                    set(re.findall(r"undefined symbol: ([^\r\n]+)", completed.stderr))
                )
                if not missing:
                    raise RuntimeError(completed.stderr)
                return {
                    **entry,
                    "reason": "Unresolved SDK dependencies: " + ", ".join(missing),
                }
            return None

        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            checked = list(pool.map(check_link, native))
        failures = {
            item["name"]: failure for item, failure in zip(native, checked) if failure
        }
        native = [item for item in native if item["name"] not in failures]
        linked = []
        for entry in automatic:
            if entry["name"] in failures:
                inventory.append({**entry, "reason": failures[entry["name"]]["reason"]})
            else:
                linked.append(entry)
        automatic = linked
    for entry in base["exports"]:
        declaration = candidates[entry["name"]]
        if entry["name"] in failures:
            raise ValueError(
                f"Explicit adapter has unresolved SDK dependencies: {entry['name']}"
            )
        entry["bindings"] = declaration["bindings"]
        entry["convention"] = declaration["convention"]
        entry["supported32"] = True
    for entry in automatic:
        entry["id"] = len(base["exports"])
        base["exports"].append(entry)
    hooks = policy["sdk_hooks"]
    for entry in base["exports"]:
        if entry["behavior"] == "sdk":
            entry["dispatch"] = hooks.get(entry["name"], "sdk")
        if entry["behavior"] == "local" and entry["dispatch"] == "sdk":
            raise ValueError(f"Missing execution service for {entry['name']}")
        if entry["name"] in policy["pe32"] or entry.get("return_layout32"):
            entry["pe32_mode"] = "unsupported"
        elif not entry["supported32"]:
            entry["pe32_mode"] = "conditional"
        else:
            entry["pe32_mode"] = "supported"
    # A domain is part of an export identity. Keep the implementation target
    # separate so ordinary and explicit adapters can share compiler-checked code.
    originals = []
    clones = []
    for entry in base["exports"]:
        groups = {}
        for binding in entry["bindings"]:
            if binding["library"] == "ucrtbase.dll":
                domain = 2 if binding["name"].startswith("_o_") else 1
            elif binding["library"] == "msvcrt.dll":
                domain = 3
            else:
                domain = 0
            groups.setdefault(domain, []).append(binding)
        for index, (domain, bindings) in enumerate(sorted(groups.items())):
            selected = copy.deepcopy(entry)
            selected["implementation"] = entry["id"]
            selected["crt_domain"] = domain
            selected["bindings"] = bindings
            (originals if index == 0 else clones).append(selected)
    base["exports"] = originals
    for entry in clones:
        entry["id"] = len(base["exports"])
        base["exports"].append(entry)
    automatic = [entry for entry in base["exports"] if "plans" in entry]
    for library in {b["library"] for e in base["exports"] for b in e["bindings"]}:
        bindings = sorted(
            (
                b
                for e in base["exports"]
                for b in e["bindings"]
                if b["library"] == library
            ),
            key=lambda b: b["name"],
        )
        used = {b["ordinal"] for b in bindings if "ordinal" in b}
        by_name = {b["name"]: b["ordinal"] for b in bindings if "ordinal" in b}
        ordinal = 1
        for binding in bindings:
            if "ordinal" not in binding:
                if binding["name"] not in by_name:
                    while ordinal in used:
                        ordinal += 1
                    by_name[binding["name"]] = ordinal
                    used.add(ordinal)
                binding["ordinal"] = by_name[binding["name"]]
                binding["synthetic_ordinal"] = True
            if not 1 <= binding["ordinal"] <= 65535:
                raise ValueError(f"Invalid PE ordinal: {binding!r}")
    base["libraries"] = sorted(
        {b["library"] for e in base["exports"] for b in e["bindings"]}
    )
    if not set(base["libraries"]) <= set(modules):
        raise ValueError("PE binding has no SDK module")
    check_coverage(native, base["exports"], inventory)
    base["unavailable"] = inventory
    base["address_bits"] = args.address_bits
    # Keep this manifest format independent from the SDK ABI hash. The schema
    # describes the fields and dispatch rules consumed by Win32Wasmify.
    base["schema_version"] = PE_MANIFEST_SCHEMA_VERSION
    base["api_sets"] = api_sets(args.wine)
    base["c_abi"] = args.c_abi
    layouts = {
        bits: {
            name: layout for name, layout in types.layouts.items() if "(" not in name
        }
        for bits, types in declarations.items()
    }
    adapter = hashlib.sha256()
    for path in [
        source / "guest/pe.c",
        source / "guest/pe.h",
        source / "guest/crt-domain.h",
        source / "sdk/pe/api.h",
        source / "sdk/pe/exports.inc",
        source / "sdk/pe/bridge.zig",
        source / "sdk/pe/policy.json",
    ]:
        adapter.update(path.read_text(encoding="utf-8").encode())
    base["adapter_abi"] = adapter.hexdigest()
    base["type_abi"] = hashlib.sha256(
        json.dumps(layouts, sort_keys=True).encode()
    ).hexdigest()
    identity = json.dumps(
        {
            "schema_version": base["schema_version"],
            "address_bits": base["address_bits"],
            "exports": base["exports"],
            "adapter": base["adapter_abi"],
            "types": base["type_abi"],
            "c_abi": args.c_abi,
            "api_sets": base["api_sets"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    base["abi"] = str(int.from_bytes(hashlib.sha256(identity).digest()[:8], "little"))
    write_data(
        args.output / "pe-exports.json", json.dumps(base, separators=(",", ":")) + "\n"
    )
    rows = [base["abi"]]
    for entry in automatic:
        plans = "".join(
            {
                "direct": "d",
                "handle": "h",
                "signed_size": "i",
                "layout": "l",
                "security": "s",
                "overlapped": "o",
                "word": "w",
                "word_input": "v",
                "handle_word": "a",
                "handle_word_input": "A",
                "registry_handle_out": "k",
                "registry_attributes": "O",
                "registry_unicode": "U",
                "client_id": "C",
            }[p]
            for p in entry["plans"]
        )
        mode = {"supported": "1", "unsupported": "0", "conditional": "n"}[
            entry["pe32_mode"]
        ]
        rows.append(
            "\t".join(
                [
                    str(entry["id"]),
                    entry["name"],
                    entry["result"],
                    plans or "-",
                    mode,
                    entry["return_status"],
                ]
            )
        )
    write_data(args.output / "pe-auto.tsv", "\n".join(rows) + "\n")
    names = []
    for entry in base["exports"]:
        for binding in entry["bindings"]:
            mask = sum(1 if bits == 32 else 2 for bits in binding["architectures"])
            names.append(
                "\t".join(
                    [str(entry["id"]), binding["library"], binding["name"], str(mask),
                     str(entry["crt_domain"]), str(entry["implementation"])]
                )
            )
    write_data(args.output / "pe-names.tsv", "\n".join(names) + "\n")
    native_names = []
    for entry in native:
        for binding in entry["bindings"]:
            mask = sum(1 if bits == 32 else 2 for bits in binding["architectures"])
            native_names.append(
                "\t".join(
                    [entry["name"], binding["library"], binding["name"], str(mask)]
                )
            )
    write_data(args.output / "sdk-names.tsv", "\n".join(native_names) + "\n")
    print(
        f"PE ABI: {len(base['exports'])} exports; {len(inventory)} unavailable exports with diagnostics."
    )


if __name__ == "__main__":
    main()
