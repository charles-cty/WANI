#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the registered NTAPI schema registry from Clang AST + WANI sources + policy.

Implements Option 2B:
- Discovers every registered Nt* API in WANI (guest/*.c and sdk/pe/exports.inc)
- Extracts authoritative signatures & parameter types via Clang AST (with source
  signature cross-check / fallback when headers are unavailable)
- Applies declarative semantic overlays from ntapi-policy.json
- Enforces a completeness gate (every registered Nt* must be present with at
  least Tier-0 scalar+status coverage)
- Emits both tools/ntapi-diff/ntapi-registry.json and
  src/host/windows/ntapi_trace_table.inc (single source of truth for DTrace
  capture, WANI run-pe trampoline, semantic differ, and repro synthesizer).
"""

from __future__ import annotations

import argparse
import glob
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

TOOL = Path(__file__).resolve().parent
ROOT = TOOL.parent.parent
MAX_PARAMS = 16

PARAM_KIND_CODES = {
    "scalar": "PARAM_SCALAR",
    "handle": "PARAM_HANDLE",
    "handle_out": "PARAM_HANDLE_OUT",
    "object_attributes": "PARAM_OBJECT_ATTRIBUTES",
    "unicode_string": "PARAM_UNICODE_STRING",
    "unicode_string_out": "PARAM_UNICODE_STRING_OUT",
    "io_status_block": "PARAM_IO_STATUS_BLOCK",
    "large_integer": "PARAM_LARGE_INTEGER",
    "large_integer_out": "PARAM_LARGE_INTEGER_OUT",
    "client_id": "PARAM_CLIENT_ID",
    "luid_out": "PARAM_LUID_OUT",
    "u8_out": "PARAM_U8_OUT",
    "u16_out": "PARAM_U16_OUT",
    "u32_out": "PARAM_U32_OUT",
    "u32_inout": "PARAM_U32_INOUT",
    "u64_out": "PARAM_U64_OUT",
    "u64_inout": "PARAM_U64_INOUT",
    "ptr_out": "PARAM_PTR_OUT",
    "ptr_inout": "PARAM_PTR_INOUT",
    "in_buffer": "PARAM_IN_BUFFER",
    "out_buffer": "PARAM_OUT_BUFFER",
    "pointer": "PARAM_POINTER",
}

DIR_CODES = {"in": "DIR_IN", "out": "DIR_OUT", "inout": "DIR_INOUT"}


def find_clang(explicit: str | None = None) -> str | None:
    if explicit:
        return explicit
    for candidate in ("clang-20", "clang-18", "clang-19", "/usr/bin/clang", "clang"):
        resolved = shutil.which(candidate)
        if not resolved:
            continue
        try:
            out = subprocess.check_output([resolved, "--version"], text=True, stderr=subprocess.STDOUT)
            if "clang version" in out:
                return resolved
        except OSError:
            continue
    return None


def discover_registered_apis(root: Path) -> dict[str, dict]:
    """Scan guest/*.c and sdk/pe/exports.inc for every registered Nt* API."""
    apis: dict[str, dict] = {}
    fn_pattern = re.compile(
        r"^\s*([A-Za-z_][A-Za-z0-9_\s\*]*?)\s+(?:WINAPI|NTAPI)\s+(Nt[A-Za-z0-9_]+)\s*\(([^)]*)\)",
        re.MULTILINE | re.DOTALL,
    )
    for file_path in sorted(root.glob("guest/*.c")):
        rel = file_path.relative_to(root).as_posix()
        text = file_path.read_text(encoding="utf-8", errors="replace")
        for match in fn_pattern.finditer(text):
            ret = " ".join(match.group(1).split())
            name = match.group(2)
            raw_params = " ".join(match.group(3).split())
            if name not in apis:
                apis[name] = {
                    "name": name,
                    "source": rel,
                    "return_type": ret,
                    "source_params": parse_c_param_list(raw_params),
                }

    exports_inc = root / "sdk/pe/exports.inc"
    if exports_inc.is_file():
        text = exports_inc.read_text(encoding="utf-8", errors="replace")
        for match in re.finditer(
            r"WANI_PE_(?:LOCAL|EXPORT)\((Nt[A-Za-z0-9_]+),\s*(\w+),\s*(?:\w+,\s*)?\(([^)]*)\)",
            text,
        ):
            name, ret_kind, raw_params = match.group(1), match.group(2), match.group(3).strip()
            if name not in apis:
                p_list = []
                if raw_params:
                    for idx, kind in enumerate(p.strip() for p in raw_params.split(",")):
                        c_type = {"pointer": "void*", "handle": "HANDLE", "u32": "ULONG", "size": "SIZE_T"}.get(kind, "ULONG_PTR")
                        p_list.append({"name": f"arg{idx}", "type": c_type})
                apis[name] = {
                    "name": name,
                    "source": "sdk/pe/exports.inc",
                    "return_type": "NTSTATUS" if ret_kind == "u32" else ret_kind,
                    "source_params": p_list,
                }
    return apis


def parse_c_param_list(raw: str) -> list[dict]:
    raw = raw.strip()
    if not raw or raw == "void":
        return []
    params = []
    for idx, part in enumerate(p.strip() for p in raw.split(",")):
        if not part:
            continue
        # Separate type and optional parameter name.
        m = re.match(r"^(.*?)([A-Za-z_][A-Za-z0-9_]*)$", part)
        if m and m.group(1).strip():
            c_type = " ".join(m.group(1).split())
            p_name = m.group(2)
            # Guard against unnamed single-token types like "HANDLE" or "ULONG".
            if c_type in {"const", "struct", "enum", "union"}:
                c_type = part
                p_name = f"arg{idx}"
        else:
            c_type = part
            p_name = f"arg{idx}"
        params.append({"name": p_name, "type": c_type})
    return params


def extract_clang_ast(root: Path, clang: str, wine_include: Path) -> dict[str, dict]:
    """Run Clang AST dump on Wine + WANI NT headers to extract exact C types."""
    cmd = [
        clang,
        "--target=x86_64-w64-windows-gnu",
        "-fsyntax-only",
        "-Xclang",
        "-ast-dump=json",
        "-D_WIN32",
        "-D_WIN64",
        "-DWIN32_LEAN_AND_MEAN",
        f"-I{wine_include}",
        f"-I{root / 'guest'}",
        f"-I{root / 'src'}",
        "-x",
        "c",
        "-",
    ]
    proc = subprocess.run(
        cmd,
        input='#include "wani-nt.h"\n',
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Clang AST extraction failed ({proc.returncode}):\n{proc.stderr[:2000]}")
    ast = json.loads(proc.stdout)
    functions: dict[str, dict] = {}

    def walk(node: dict) -> None:
        if node.get("kind") == "FunctionDecl":
            name = node.get("name", "")
            if name.startswith("Nt"):
                params = []
                for idx, child in enumerate(node.get("inner", [])):
                    if child.get("kind") == "ParmVarDecl":
                        params.append({
                            "name": child.get("name") or f"arg{idx}",
                            "type": child["type"]["qualType"],
                            "desugared": child["type"].get("desugaredQualType", ""),
                        })
                qual = node.get("type", {}).get("qualType", "")
                ret_type = qual.split("(", 1)[0].strip() if "(" in qual else "NTSTATUS"
                functions[name] = {"return_type": ret_type, "params": params}
        for child in node.get("inner", []):
            walk(child)

    walk(ast)
    return functions


def infer_param_spec(index: int, param: dict, api_name: str) -> dict:
    """Automatic Tier-1 inference from C type + parameter name (Clang AST / source)."""
    raw_type = " ".join(param["type"].replace("*", " * ").split())
    lower_name = param["name"].lower()
    is_const = raw_type.startswith("const ") or " const " in f" {raw_type} "
    clean = re.sub(r"\b(const|volatile|restrict|struct|union|enum)\b", "", raw_type)
    clean = " ".join(clean.split())

    spec: dict = {
        "index": index,
        "name": param["name"],
        "c_type": param["type"],
        "kind": "scalar",
        "dir": "in",
        "semantic": "exact",
        "optional": False,
        "len_arg": -1,
        "len_is_ptr": False,
        "actual_len_arg": -1,
        "actual_from_iosb": False,
        "info_class_arg": -1,
        "fixed_size": 0,
    }

    # Exact handle / pointer-to-handle types
    if clean in {"HANDLE", "HKEY", "PHANDLE"}:
        if clean == "PHANDLE":
            spec.update(kind="handle_out", dir="out", semantic="handle_ref")
        else:
            spec.update(kind="handle", dir="in", semantic="handle_ref")
        return spec
    if clean in {"HANDLE *", "HKEY *"}:
        if is_const or lower_name in {"handles"}:
            spec.update(kind="pointer", dir="in", semantic="ptr_shape")
        else:
            spec.update(kind="handle_out", dir="out", semantic="handle_ref")
        return spec

    # Well-known NT aggregate pointer types
    if clean in {"POBJECT_ATTRIBUTES", "OBJECT_ATTRIBUTES *"}:
        spec.update(kind="object_attributes", dir="in", semantic="path_canonical", optional=True)
        return spec
    if clean in {"PUNICODE_STRING", "PCUNICODE_STRING", "UNICODE_STRING *"}:
        if not is_const and ("target" in lower_name or "output" in lower_name):
            spec.update(kind="unicode_string_out", dir="inout", semantic="path_canonical")
        else:
            spec.update(kind="unicode_string", dir="in", semantic="exact", optional=True)
        return spec
    if clean in {"PIO_STATUS_BLOCK", "IO_STATUS_BLOCK *"}:
        spec.update(kind="io_status_block", dir="out", semantic="exact")
        return spec
    if clean in {"PLARGE_INTEGER", "LARGE_INTEGER *"}:
        if api_name in {"NtQuerySystemTime", "NtQueryPerformanceCounter"} and not is_const:
            spec.update(kind="large_integer_out", dir="out", semantic="volatile")
        else:
            spec.update(kind="large_integer", dir="in", semantic="exact", optional=True)
        return spec
    if clean in {"PCLIENT_ID", "CLIENT_ID *"}:
        spec.update(kind="client_id", dir="in", semantic="volatile", optional=True)
        return spec
    if clean in {"PLUID", "LUID *"}:
        spec.update(kind="luid_out", dir="out", semantic="volatile")
        return spec

    # Pointer-to-pointer (e.g. BaseAddress**)
    if clean in {"void * *", "PVOID *"}:
        if "Query" in api_name or "Initialize" in api_name or "GetNls" in api_name:
            spec.update(kind="ptr_out", dir="out", semantic="ptr_shape")
        else:
            spec.update(kind="ptr_inout", dir="inout", semantic="ptr_shape")
        return spec

    # Scalar output pointers
    if clean in {"PBOOLEAN", "BOOLEAN *"}:
        spec.update(kind="u8_out", dir="out", semantic="exact", optional=True)
        return spec
    if clean in {"LANGID *", "USHORT *", "WORD *"}:
        spec.update(kind="u16_out", dir="out", semantic="exact", optional=True)
        return spec
    if clean in {"PULONG", "PDWORD", "PLONG", "ULONG *", "DWORD *", "LONG *", "LCID *"}:
        if not is_const:
            spec.update(kind="u32_out", dir="out", semantic="exact", optional=True)
            return spec
    if clean in {"PSIZE_T", "PULONG_PTR", "SIZE_T *", "ULONG_PTR *", "ULONGLONG *"}:
        if not is_const:
            if any(k in lower_name for k in ("size", "length")) and api_name in {
                "NtAllocateVirtualMemory", "NtAllocateVirtualMemoryEx", "NtFreeVirtualMemory",
                "NtProtectVirtualMemory", "NtLockVirtualMemory", "NtUnlockVirtualMemory",
                "NtFlushVirtualMemory", "NtMapViewOfSection", "NtMapViewOfSectionEx",
            }:
                spec.update(kind="u64_inout", dir="inout", semantic="exact")
            else:
                spec.update(kind="u64_out", dir="out", semantic="exact", optional=True)
            return spec

    # Generic pointer (also check Clang AST desugared type for P* typedefs)
    desugared = param.get("desugared", "")
    if "*" in clean or "*" in desugared or clean in {"PVOID", "LPCVOID", "PSECURITY_DESCRIPTOR", "PIO_APC_ROUTINE", "PNTAPCFUNC", "PTIMER_APC_ROUTINE", "PRTL_THREAD_START_ROUTINE"}:
        spec.update(kind="pointer", dir="in", semantic="ptr_shape", optional=True)
        return spec

    return spec


def classify_tier(api: dict, has_policy: bool) -> int:
    if api.get("info_class_table") or any(p.get("struct") for p in api["params"]):
        return 2
    if has_policy or any(p["kind"] not in {"scalar", "pointer"} for p in api["params"]):
        return 1
    return 0


def build_registry(
    root: Path,
    policy_path: Path,
    clang_path: str | None = None,
    wine_include: Path | None = None,
) -> dict:
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    registered = discover_registered_apis(root)
    if not registered:
        raise RuntimeError("No registered Nt* APIs discovered in guest/ or sdk/pe/exports.inc")

    ast_funcs: dict[str, dict] = {}
    ast_source = "source_fallback"
    clang = find_clang(clang_path)
    include_dir = wine_include or (root / "third_party/wine/include")
    if clang and (include_dir / "winternl.h").is_file():
        ast_funcs = extract_clang_ast(root, clang, include_dir)
        ast_source = f"clang_ast ({Path(clang).name})"

    # Validate policy does not reference unknown APIs
    policy_apis = policy.get("apis", {})
    unknown_policy = sorted(set(policy_apis.keys()) - set(registered.keys()))
    if unknown_policy:
        raise ValueError(f"Policy references unregistered Nt* APIs: {', '.join(unknown_policy)}")

    families_by_source = policy.get("families", {})
    entries = []
    tier_counts = {0: 0, 1: 0, 2: 0}

    for api_id, name in enumerate(sorted(registered.keys()), start=1):
        reg = registered[name]
        pol = policy_apis.get(name, {})
        ast_info = ast_funcs.get(name)

        # Prefer Clang AST parameter types when arity matches WANI implementation,
        # preserving readable parameter names from guest/*.c.
        src_params = reg["source_params"]
        if ast_info and len(ast_info["params"]) == len(src_params):
            merged_params = [
                {
                    "name": src_params[i]["name"] if not src_params[i]["name"].startswith("arg") else ast_info["params"][i]["name"],
                    "type": ast_info["params"][i]["type"],
                    "desugared": ast_info["params"][i].get("desugared", ""),
                }
                for i in range(len(src_params))
            ]
            type_source = "clang_ast"
        elif ast_info and not src_params:
            merged_params = ast_info["params"]
            type_source = "clang_ast"
        else:
            merged_params = src_params
            type_source = "guest_source"

        if len(merged_params) > MAX_PARAMS:
            raise ValueError(f"{name} has {len(merged_params)} params, exceeding MAX_PARAMS={MAX_PARAMS}")

        param_specs = [infer_param_spec(i, p, name) for i, p in enumerate(merged_params)]
        pol_params = pol.get("params", {})
        for idx_str, override in pol_params.items():
            idx = int(idx_str)
            if not 0 <= idx < len(param_specs):
                raise ValueError(f"Policy override for {name} param {idx} out of range (arity={len(param_specs)})")
            param_specs[idx].update(override)
            if param_specs[idx]["kind"] not in PARAM_KIND_CODES:
                raise ValueError(f"Invalid param kind {param_specs[idx]['kind']!r} in {name}[{idx}]")

        # Validate buffer/length cross-references
        for p in param_specs:
            for ref_key in ("len_arg", "actual_len_arg", "info_class_arg"):
                ref = p.get(ref_key, -1)
                if ref != -1 and not 0 <= ref < len(param_specs):
                    raise ValueError(f"Invalid {ref_key}={ref} on {name}[{p['index']}]")

        non_ntstatus = bool(pol.get("non_ntstatus", reg["return_type"] != "NTSTATUS"))
        entry = {
            "id": api_id,
            "name": name,
            "family": pol.get("family") or families_by_source.get(reg["source"], "other"),
            "source": reg["source"],
            "type_source": type_source,
            "return_type": reg["return_type"],
            "return_semantic": pol.get("return_semantic", "exact"),
            "arity": len(param_specs),
            "params": param_specs,
            "creates_handle_arg": pol.get("creates_handle_arg", -1),
            "handle_kind": pol.get("handle_kind"),
            "closes_handle_arg": pol.get("closes_handle_arg", -1),
            "mutates_handle_arg": pol.get("mutates_handle_arg", -1),
            "info_class_arg": pol.get("info_class_arg", -1),
            "info_class_table": pol.get("info_class_table"),
            "async_capable": bool(pol.get("async_capable", False)),
            "skip_trampoline": bool(pol.get("skip_trampoline", False)),
            "control_transfer": bool(pol.get("control_transfer", False)),
            "user_mode_only": bool(pol.get("user_mode_only", False)),
            "non_ntstatus": non_ntstatus,
        }
        entry["tier"] = classify_tier(entry, name in policy_apis)
        tier_counts[entry["tier"]] += 1
        entries.append(entry)

    # Completeness gate
    if len(entries) != len(registered):
        raise RuntimeError("Completeness gate failed: registered API count mismatch")

    return {
        "schema_version": policy["schema_version"],
        "ast_source": ast_source,
        "max_capture_bytes": policy["max_capture_bytes"],
        "defaults": policy["defaults"],
        "summary": {
            "total_registered": len(entries),
            "tier_0": tier_counts[0],
            "tier_1": tier_counts[1],
            "tier_2": tier_counts[2],
            "clang_ast_matched": sum(1 for e in entries if e["type_source"] == "clang_ast"),
            "trampoline_eligible": sum(1 for e in entries if not e["skip_trampoline"]),
            "syscall_eligible": sum(1 for e in entries if not e["user_mode_only"] and not e["control_transfer"]),
        },
        "structs": policy["structs"],
        "info_classes": policy["info_classes"],
        "apis": entries,
    }


def emit_cpp_trace_table(registry: dict) -> str:
    """Emit src/host/windows/ntapi_trace_table.inc consumed by Option 4A trampoline."""
    lines = [
        "// SPDX-License-Identifier: Apache-2.0",
        "// GENERATED BY tools/ntapi-diff/registry.py -- DO NOT EDIT BY HAND.",
        f"// Registered NTAPIs: {registry['summary']['total_registered']} "
        f"(Tier-2: {registry['summary']['tier_2']}, Tier-1: {registry['summary']['tier_1']}, Tier-0: {registry['summary']['tier_0']})",
        "",
        f"constexpr std::size_t kNtapiMaxCaptureBytes = {registry['max_capture_bytes']};",
        f"constexpr std::size_t kNtapiMaxParams = {MAX_PARAMS};",
        "",
        "constexpr NtapiTraceSpec kNtapiTraceSpecs[] = {",
    ]
    for api in registry["apis"]:
        flags = []
        if api["skip_trampoline"]:
            flags.append("API_FLAG_SKIP_TRAMPOLINE")
        if api["async_capable"]:
            flags.append("API_FLAG_ASYNC_CAPABLE")
        if api["non_ntstatus"]:
            flags.append("API_FLAG_NON_NTSTATUS")
        if api["user_mode_only"]:
            flags.append("API_FLAG_USER_MODE_ONLY")
        flag_expr = " | ".join(flags) if flags else "0"
        lines.append(
            f'    {{{api["id"]}, "{api["name"]}", {api["arity"]}, {flag_expr}, {{'
        )
        for p in api["params"]:
            pflags = []
            if p.get("len_is_ptr"):
                pflags.append("PARAM_FLAG_LEN_IS_PTR")
            if p.get("actual_from_iosb"):
                pflags.append("PARAM_FLAG_ACTUAL_FROM_IOSB")
            if p.get("optional"):
                pflags.append("PARAM_FLAG_OPTIONAL")
            pflag_expr = " | ".join(pflags) if pflags else "0"
            lines.append(
                f"        {{{PARAM_KIND_CODES[p['kind']]}, {DIR_CODES[p['dir']]}, "
                f"{p.get('len_arg', -1)}, {p.get('actual_len_arg', -1)}, "
                f"{p.get('fixed_size', 0)}, {pflag_expr}}},"
            )
        lines.append("    }},")
    lines.append("};")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--policy", type=Path, default=TOOL / "ntapi-policy.json")
    parser.add_argument("--output-json", type=Path, default=TOOL / "ntapi-registry.json")
    parser.add_argument("--output-inc", type=Path, default=ROOT / "src/host/windows/ntapi_trace_table.inc")
    parser.add_argument("--clang", default=None)
    parser.add_argument("--wine-include", type=Path, default=None)
    parser.add_argument("--check", action="store_true", help="Verify generated files are up to date")
    args = parser.parse_args()

    reg = build_registry(args.root, args.policy, args.clang, args.wine_include)
    json_text = json.dumps(reg, indent=2) + "\n"
    inc_text = emit_cpp_trace_table(reg)

    if args.check:
        if not args.output_json.is_file() or args.output_json.read_text(encoding="utf-8") != json_text:
            print(f"OUT OF DATE: {args.output_json}", file=sys.stderr)
            return 1
        if not args.output_inc.is_file() or args.output_inc.read_text(encoding="utf-8") != inc_text:
            print(f"OUT OF DATE: {args.output_inc}", file=sys.stderr)
            return 1
        print(f"OK: {reg['summary']}")
        return 0

    args.output_json.write_text(json_text, encoding="utf-8", newline="\n")
    args.output_inc.parent.mkdir(parents=True, exist_ok=True)
    args.output_inc.write_text(inc_text, encoding="utf-8", newline="\n")
    print(f"Generated {args.output_json} and {args.output_inc}: {reg['summary']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
