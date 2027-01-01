#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Automatic minimal reproducer synthesis, verification, and ddmin minimization.

Implements Option 5A:
- Causal handle/state dependency slicing from CanonicalTrace
- Self-contained Windows x64 C reproducer synthesis (repro.c + repro.toml)
- Pluggable dual-run oracle verification + two-stage ddmin minimization
- Strict per-finding error/timeout isolation with failure taxonomy & retained artifacts
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import shutil
import time
from typing import Any, Callable

from trace_ir import CallRecord, CanonicalTrace, ParamValue, canonicalize_path

REPRO_STATUSES = {
    "verified_minimized",
    "verified_unminimized",
    "repro_did_not_reproduce",
    "compile_failed",
    "synthesis_unsupported",
    "missing_precondition",
    "timeout",
    "verification_skipped_offline",
}

PSEUDO_HANDLE_C = {
    "H#null": "NULL",
    "H#current_process": "(HANDLE)(LONG_PTR)-1",
    "H#current_thread": "(HANDLE)(LONG_PTR)-2",
    "H#current_process_token": "(HANDLE)(LONG_PTR)-4",
    "H#current_thread_token": "(HANDLE)(LONG_PTR)-5",
    "H#current_effective_token": "(HANDLE)(LONG_PTR)-6",
}


@dataclass
class CausalSlice:
    finding_id: str
    target_call_index: int
    calls: list[CallRecord]
    original_trace_calls: int
    missing_handles: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    fixture_relpaths: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "target_call_index": self.target_call_index,
            "original_trace_calls": self.original_trace_calls,
            "sliced_calls": len(self.calls),
            "missing_handles": self.missing_handles,
            "warnings": self.warnings,
            "fixture_relpaths": self.fixture_relpaths,
            "calls": [
                {
                    "call_index": c.call_index,
                    "api": c.api,
                    "status": c.status,
                    "info_class": c.info_class,
                    "info_class_name": c.info_class_name,
                    "created_handle": c.created_handle,
                    "used_handles": c.used_handles,
                }
                for c in self.calls
            ],
        }


@dataclass
class OracleResult:
    compiled: bool
    reproduced: bool
    matched_repeats: int = 0
    total_repeats: int = 0
    error: str | None = None
    compile_log: str | None = None
    run_log: str | None = None


@dataclass
class ReproResult:
    finding_id: str
    api: str
    status: str
    repro_dir: str
    repro_c: str | None = None
    repro_toml: str | None = None
    slice_json: str | None = None
    original_trace_calls: int = 0
    sliced_calls: int = 0
    minimized_calls: int = 0
    ddmin_iterations: int = 0
    verified_repeats: str | None = None
    failure_reasons: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)
    diagnostics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def extract_causal_slice(
    finding: dict[str, Any],
    trace: CanonicalTrace,
    *,
    work_dir: str | None = None,
    guest_cwd: str = "C:\\",
) -> CausalSlice:
    """Backward dependency slice over handle creators and handle state mutators."""
    target_idx = finding.get("native_call_index")
    if target_idx is None or trace.side == "wani":
        target_idx = finding.get("wani_call_index")
    if target_idx is None or not (0 <= target_idx < len(trace.calls)):
        return CausalSlice(
            finding_id=finding["finding_id"],
            target_call_index=-1,
            calls=[],
            original_trace_calls=len(trace.calls),
            warnings=["No valid call index recorded in finding for slicing"],
        )

    selected: set[int] = {target_idx}
    queue: list[int] = [target_idx]
    missing_handles: list[str] = []
    warnings: list[str] = []

    while queue:
        cidx = queue.pop(0)
        call = trace.calls[cidx]
        for hid in call.used_handles:
            if hid in PSEUDO_HANDLE_C:
                continue
            if hid.startswith("H#ext_"):
                if hid not in missing_handles:
                    missing_handles.append(hid)
                continue
            hinfo = trace.handles.get(hid)
            if not hinfo:
                if hid not in missing_handles:
                    missing_handles.append(hid)
                continue
            if hinfo.creator_call < cidx and hinfo.creator_call not in selected:
                selected.add(hinfo.creator_call)
                queue.append(hinfo.creator_call)
            for midx in hinfo.mutator_calls:
                if midx < cidx and midx not in selected:
                    selected.add(midx)
                    queue.append(midx)

    sliced_calls = [trace.calls[i] for i in sorted(selected)]
    fixture_paths: list[str] = []

    for call in sliced_calls:
        if call.async_pending:
            warnings.append(f"Call #{call.call_index} ({call.api}) returned STATUS_PENDING (async race risk)")
        for pv in call.inputs:
            if pv.truncated:
                warnings.append(f"Call #{call.call_index} ({call.api}) input param {pv.index} ({pv.name}) was truncated at {pv.total_len} bytes")
            if pv.fault:
                warnings.append(f"Call #{call.call_index} ({call.api}) input param {pv.index} ({pv.name}) faulted during capture")
            if pv.kind == "object_attributes" and isinstance(pv.value, dict) and pv.value.get("path"):
                canon = canonicalize_path(pv.value["path"], work_dir=call.work_dir or work_dir, guest_cwd=guest_cwd)
                if canon and canon.startswith("$work\\"):
                    rel = canon[len("$work\\"):].replace("\\", "/")
                    if rel and rel not in fixture_paths:
                        fixture_paths.append(rel)

    return CausalSlice(
        finding_id=finding["finding_id"],
        target_call_index=target_idx,
        calls=sliced_calls,
        original_trace_calls=len(trace.calls),
        missing_handles=missing_handles,
        warnings=warnings,
        fixture_relpaths=fixture_paths,
    )


def _c_wstring_literal(text: str) -> str:
    escaped = []
    utf16 = text.encode("utf-16-le", errors="surrogatepass")
    previous_hex_escape = False
    for offset in range(0, len(utf16), 2):
        code = int.from_bytes(utf16[offset:offset + 2], "little")
        ch = chr(code)
        if previous_hex_escape and ch in "0123456789abcdefABCDEF":
            escaped.append('" L"')
        if ch == "\\":
            escaped.append("\\\\")
        elif ch == '"':
            escaped.append('\\"')
        elif 32 <= code <= 126:
            escaped.append(ch)
        else:
            escaped.append(f"\\x{code:04x}")
        previous_hex_escape = not 32 <= code <= 126
    return 'L"' + "".join(escaped) + '"'


def _handle_c_var(hid: str | None, defined_handles: set[str]) -> str:
    if not hid:
        return "NULL"
    if hid in PSEUDO_HANDLE_C:
        return PSEUDO_HANDLE_C[hid]
    var = "h_" + hid.replace("#", "_").replace("-", "_")
    if var in defined_handles:
        return var
    return "NULL"


def _c_param_type(kind: str) -> str:
    return {
        "scalar": "ULONG_PTR",
        "handle": "HANDLE",
        "handle_out": "HANDLE*",
        "object_attributes": "OBJECT_ATTRIBUTES*",
        "unicode_string": "UNICODE_STRING*",
        "unicode_string_out": "UNICODE_STRING*",
        "io_status_block": "IO_STATUS_BLOCK*",
        "large_integer": "LARGE_INTEGER*",
        "large_integer_out": "LARGE_INTEGER*",
        "client_id": "CLIENT_ID*",
        "luid_out": "LUID*",
        "u8_out": "BOOLEAN*",
        "u16_out": "USHORT*",
        "u32_out": "ULONG*",
        "u32_inout": "ULONG*",
        "u64_out": "SIZE_T*",
        "u64_inout": "SIZE_T*",
        "ptr_out": "void**",
        "ptr_inout": "void**",
        "in_buffer": "void*",
        "out_buffer": "void*",
        "pointer": "void*",
    }.get(kind, "ULONG_PTR")


def synthesize_repro_c(
    calls: list[CallRecord],
    finding: dict[str, Any],
    registry: dict,
    *,
    work_dir: str | None = None,
    guest_cwd: str = "C:\\",
    buffer_cap_override: int | None = None,
) -> tuple[str, list[str]]:
    """Synthesize a standalone, MSVC/Clang-compilable Windows x64 C reproducer."""
    by_name = {a["name"]: a for a in registry["apis"]}
    issues: list[str] = []
    if not calls:
        return "", ["Causal slice is empty"]

    used_apis = sorted({c.api for c in calls})
    for api in used_apis:
        if api not in by_name:
            issues.append(f"Unregistered API in slice: {api}")
    if issues:
        return "", issues

    lines: list[str] = [
        "/* SPDX-License-Identifier: Apache-2.0 */",
        f"/* Auto-generated minimal NTAPI differential reproducer for {finding['finding_id']} */",
        f"/* Target API: {finding['api']} ({finding['category']}) */",
        f"/* Summary: {finding['summary']} */",
        "#define WIN32_LEAN_AND_MEAN",
        "#include <windows.h>",
        "#include <winternl.h>",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <string.h>",
        "",
        "typedef BOOLEAN (WINAPI *Fn_RtlDosPathNameToNtPathName_U)(PCWSTR, UNICODE_STRING*, PWSTR*, void*);",
        "",
    ]

    # Emit dynamic ntdll.dll typedefs so every registered NTAPI compiles cleanly without WDK headers.
    for api in used_apis:
        spec = by_name[api]
        ret = "ULONG" if spec["non_ntstatus"] else "NTSTATUS"
        if spec["arity"] == 0:
            plist = "void"
        else:
            plist = ", ".join(_c_param_type(p["kind"]) for p in spec["params"])
        lines.append(f"typedef {ret} (WINAPI *Fn_{api})({plist});")
    lines.append("")

    lines.extend([
        "static void init_nt_path(UNICODE_STRING* out, WCHAR* storage, size_t cap_wchars, const WCHAR* raw, int is_rel_work)",
        "{",
        "    if (is_rel_work) {",
        "        WCHAR full[512];",
        "        DWORD n = GetFullPathNameW(raw, 512, full, NULL);",
        "        if (n > 0 && n < 500) {",
        "            size_t len = (size_t)n;",
        "            if (len + 4 < cap_wchars) {",
        '                memcpy(storage, L"\\\\??\\\\", 4 * sizeof(WCHAR));',
        "                memcpy(storage + 4, full, (len + 1) * sizeof(WCHAR));",
        "                out->Buffer = storage;",
        "                out->Length = (USHORT)((len + 4) * sizeof(WCHAR));",
        "                out->MaximumLength = (USHORT)((len + 5) * sizeof(WCHAR));",
        "                return;",
        "            }",
        "        }",
        "    }",
        "    size_t len = wcslen(raw);",
        "    if (len >= cap_wchars) len = cap_wchars - 1;",
        "    memcpy(storage, raw, len * sizeof(WCHAR));",
        "    storage[len] = 0;",
        "    out->Buffer = storage;",
        "    out->Length = (USHORT)(len * sizeof(WCHAR));",
        "    out->MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));",
        "}",
        "",
        "int main(void)",
        "{",
        '    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");',
        "    if (!ntdll) return 90;",
    ])

    for api in used_apis:
        lines.append(f'    Fn_{api} p_{api} = (Fn_{api})GetProcAddress(ntdll, "{api}");')
        lines.append(f"    if (!p_{api}) return 91;")
    lines.append('    typedef NTSTATUS (WINAPI *Fn_MarkerClose)(HANDLE);')
    lines.append('    Fn_MarkerClose p_marker_close = (Fn_MarkerClose)GetProcAddress(ntdll, "NtClose");')
    lines.append("")

    # Declare logical handle variables created within the slice.
    defined_handles: set[str] = set()
    created_vars: list[str] = []
    for call in calls:
        if call.created_handle and call.created_handle not in PSEUDO_HANDLE_C:
            var = "h_" + call.created_handle.replace("#", "_").replace("-", "_")
            if var not in defined_handles:
                defined_handles.add(var)
                created_vars.append(var)
                lines.append(f"    HANDLE {var} = NULL;")
    if created_vars:
        lines.append("")

    lines.append("    if (p_marker_close) p_marker_close((HANDLE)(LONG_PTR)-10157);")

    for step, call in enumerate(calls):
        spec = by_name[call.api]
        in_map = {p.index: p for p in call.inputs}
        out_map = {p.index: p for p in call.outputs}
        is_target = step == len(calls) - 1

        lines.append(f"    /* Step {step}: {call.api} (orig call #{call.call_index}, native status=0x{call.status}) */")
        lines.append("    {")

        arg_exprs: list[str] = []
        len_overrides: dict[int, int] = {}
        buffer_sizes: dict[int, int] = {}

        for pspec in spec["params"]:
            i = pspec["index"]
            kind = pspec["kind"]
            in_pv = in_map.get(i)
            out_pv = out_map.get(i)

            if kind in {"in_buffer", "out_buffer"}:
                raw = (in_pv.raw if in_pv else (out_pv.raw if out_pv else 0))
                if raw == 0:
                    continue
                cap = pspec.get("fixed_size", 0)
                if pspec.get("len_arg", -1) >= 0:
                    lpv = in_map.get(pspec["len_arg"])
                    if lpv is None or not isinstance(lpv.value, int):
                        return "", [f"{call.api} param {i}: buffer capacity was not captured"]
                    cap = lpv.value
                if (
                    kind == "out_buffer" and is_target and buffer_cap_override is not None
                    and cap > buffer_cap_override and pspec.get("len_arg", -1) >= 0
                ):
                    cap = buffer_cap_override
                    len_overrides[pspec["len_arg"]] = cap
                if cap < 0 or cap > 65536:
                    return "", [f"{call.api} param {i}: buffer capacity {cap} exceeds the synthesis limit"]
                buffer_sizes[i] = cap
                if kind == "in_buffer":
                    data = bytes.fromhex(in_pv.bytes_hex) if in_pv and in_pv.bytes_hex else b""
                    if len(data) < cap or (in_pv and in_pv.fault):
                        return "", [f"{call.api} param {i}: input buffer was not fully captured"]
                else:
                    lines.append(f"        static unsigned char s{step}_out_{i}[{max(1, cap)}];")
                    lines.append(f"        memset(s{step}_out_{i}, 0, sizeof(s{step}_out_{i}));")

        for pspec in spec["params"]:
            i = pspec["index"]
            kind = pspec["kind"]
            in_pv = in_map.get(i)
            out_pv = out_map.get(i)
            raw = in_pv.raw if in_pv is not None else (out_pv.raw if out_pv is not None else 0)

            if kind == "scalar":
                val = len_overrides.get(i, in_pv.value if in_pv and isinstance(in_pv.value, int) else raw)
                arg_exprs.append(f"(ULONG_PTR)0x{val:x}ULL")
            elif kind == "handle":
                hid = in_pv.handle_id if in_pv else None
                if hid and hid.startswith("H#ext_"):
                    arg_exprs.append(f"(HANDLE)(ULONG_PTR)0x{raw:x}ULL")
                else:
                    arg_exprs.append(_handle_c_var(hid, defined_handles))
            elif kind == "handle_out":
                if call.created_handle and i == spec.get("creates_handle_arg", -1):
                    arg_exprs.append("&" + _handle_c_var(call.created_handle, defined_handles))
                elif raw:
                    lines.append(f"        HANDLE s{step}_h_{i} = NULL;")
                    arg_exprs.append(f"&s{step}_h_{i}")
                else:
                    arg_exprs.append("NULL")
            elif kind == "object_attributes":
                if not raw or not in_pv or not isinstance(in_pv.value, dict):
                    arg_exprs.append("NULL")
                else:
                    oa_val = in_pv.value
                    root_expr = _handle_c_var(in_pv.root_handle_id, defined_handles)
                    attr_val = int(oa_val.get("attr", 0))
                    raw_path = oa_val.get("path")
                    if raw_path is not None:
                        canon = canonicalize_path(raw_path, work_dir=call.work_dir or work_dir, guest_cwd=guest_cwd)
                        if canon and canon.startswith("$work\\"):
                            rel = canon[len("$work\\"):]
                            lines.append(f"        WCHAR s{step}_pbuf_{i}[512];")
                            lines.append(f"        UNICODE_STRING s{step}_us_{i};")
                            lines.append(f"        init_nt_path(&s{step}_us_{i}, s{step}_pbuf_{i}, 512, {_c_wstring_literal(rel)}, 1);")
                        else:
                            lines.append(f"        WCHAR s{step}_pbuf_{i}[512];")
                            lines.append(f"        UNICODE_STRING s{step}_us_{i};")
                            lines.append(f"        init_nt_path(&s{step}_us_{i}, s{step}_pbuf_{i}, 512, {_c_wstring_literal(raw_path)}, 0);")
                        name_expr = f"&s{step}_us_{i}"
                    else:
                        name_expr = "NULL"
                    lines.append(f"        OBJECT_ATTRIBUTES s{step}_oa_{i};")
                    lines.append(f"        InitializeObjectAttributes(&s{step}_oa_{i}, {name_expr}, 0x{attr_val:x}u, {root_expr}, NULL);")
                    arg_exprs.append(f"&s{step}_oa_{i}")
            elif kind == "unicode_string":
                if not raw or not in_pv or in_pv.value is None:
                    arg_exprs.append("NULL")
                else:
                    lines.append(f"        WCHAR s{step}_ubuf_{i}[512];")
                    lines.append(f"        UNICODE_STRING s{step}_us_{i};")
                    lines.append(f"        init_nt_path(&s{step}_us_{i}, s{step}_ubuf_{i}, 512, {_c_wstring_literal(str(in_pv.value))}, 0);")
                    arg_exprs.append(f"&s{step}_us_{i}")
            elif kind == "unicode_string_out":
                if not raw:
                    arg_exprs.append("NULL")
                else:
                    lines.append(f"        WCHAR s{step}_uout_{i}[260];")
                    lines.append(f"        UNICODE_STRING s{step}_us_{i} = {{0, sizeof(s{step}_uout_{i}), s{step}_uout_{i}}};")
                    arg_exprs.append(f"&s{step}_us_{i}")
            elif kind == "io_status_block":
                if not raw:
                    arg_exprs.append("NULL")
                else:
                    lines.append(f"        IO_STATUS_BLOCK s{step}_iosb_{i} = {{0}};")
                    arg_exprs.append(f"&s{step}_iosb_{i}")
            elif kind in {"large_integer", "large_integer_out"}:
                if not raw:
                    arg_exprs.append("NULL")
                else:
                    init_v = in_pv.value if (in_pv and isinstance(in_pv.value, int)) else 0
                    lines.append(f"        LARGE_INTEGER s{step}_li_{i}; s{step}_li_{i}.QuadPart = {init_v}LL;")
                    arg_exprs.append(f"&s{step}_li_{i}")
            elif kind == "client_id":
                if not raw:
                    arg_exprs.append("NULL")
                else:
                    lines.append(f"        CLIENT_ID s{step}_cid_{i} = {{ (HANDLE)(ULONG_PTR)GetCurrentProcessId(), (HANDLE)(ULONG_PTR)GetCurrentThreadId() }};")
                    arg_exprs.append(f"&s{step}_cid_{i}")
            elif kind == "luid_out":
                if not raw:
                    arg_exprs.append("NULL")
                else:
                    lines.append(f"        LUID s{step}_luid_{i} = {{0, 0}};")
                    arg_exprs.append(f"&s{step}_luid_{i}")
            elif kind == "u8_out":
                if not raw:
                    arg_exprs.append("NULL")
                else:
                    lines.append(f"        BOOLEAN s{step}_u8_{i} = 0;")
                    arg_exprs.append(f"&s{step}_u8_{i}")
            elif kind == "u16_out":
                if not raw:
                    arg_exprs.append("NULL")
                else:
                    lines.append(f"        USHORT s{step}_u16_{i} = 0;")
                    arg_exprs.append(f"&s{step}_u16_{i}")
            elif kind in {"u32_out", "u32_inout"}:
                if not raw:
                    arg_exprs.append("NULL")
                else:
                    init_v = len_overrides.get(i, in_pv.value if (kind == "u32_inout" and in_pv and isinstance(in_pv.value, int)) else 0)
                    lines.append(f"        ULONG s{step}_u32_{i} = 0x{init_v:x}u;")
                    arg_exprs.append(f"&s{step}_u32_{i}")
            elif kind in {"u64_out", "u64_inout"}:
                if not raw:
                    arg_exprs.append("NULL")
                else:
                    init_v = len_overrides.get(i, in_pv.value if (kind == "u64_inout" and in_pv and isinstance(in_pv.value, int)) else 0)
                    lines.append(f"        SIZE_T s{step}_u64_{i} = 0x{init_v:x}ULL;")
                    arg_exprs.append(f"&s{step}_u64_{i}")
            elif kind in {"ptr_out", "ptr_inout"}:
                if not raw:
                    arg_exprs.append("NULL")
                else:
                    lines.append(f"        void* s{step}_ptr_{i} = NULL;")
                    arg_exprs.append(f"&s{step}_ptr_{i}")
            elif kind == "in_buffer":
                if not raw or not in_pv:
                    arg_exprs.append("NULL")
                else:
                    data = bytes.fromhex(in_pv.bytes_hex)[:buffer_sizes[i]] if in_pv.bytes_hex else b""
                    if data:
                        hex_items = ", ".join(f"0x{b:02x}" for b in data)
                        lines.append(f"        static const unsigned char s{step}_in_{i}[{len(data)}] = {{ {hex_items} }};")
                        arg_exprs.append(f"(void*)s{step}_in_{i}")
                    else:
                        lines.append(f"        unsigned char s{step}_in_{i}[1] = {{0}};")
                        arg_exprs.append(f"(void*)s{step}_in_{i}")
            elif kind == "out_buffer":
                if not raw:
                    arg_exprs.append("NULL")
                else:
                    arg_exprs.append(f"(void*)s{step}_out_{i}")
            else:
                arg_exprs.append("NULL")

        call_args = ", ".join(arg_exprs)
        ret_t = "ULONG" if spec["non_ntstatus"] else "NTSTATUS"
        lines.append(f"        {ret_t} st = p_{call.api}({call_args});")
        if is_target:
            lines.append(f'        printf("REPRO_TARGET api={call.api} status=0x%08lx\\n", (unsigned long)st);')
        else:
            lines.append("        (void)st;")
        lines.append("    }")

    lines.append("    if (p_marker_close) p_marker_close((HANDLE)(LONG_PTR)-10158);")

    # Close any created handles cleanly at exit.
    if created_vars:
        lines.append("    if (p_marker_close) {")
        for var in reversed(created_vars):
            lines.append(f"        if ({var}) p_marker_close({var});")
        lines.append("    }")

    lines.extend([
        "    return 0;",
        "}",
        "",
    ])
    return "\n".join(lines), issues


def write_repro_bundle(
    repro_dir: Path,
    c_source: str,
    finding: dict[str, Any],
    slice_obj: CausalSlice,
    fixture_source_root: Path | None = None,
) -> tuple[Path, Path, Path]:
    repro_dir.mkdir(parents=True, exist_ok=True)
    c_path = repro_dir / "repro.c"
    toml_path = repro_dir / "repro.toml"
    slice_path = repro_dir / "slice.json"

    c_path.write_text(c_source, encoding="utf-8", newline="\n")
    slice_path.write_text(json.dumps(slice_obj.to_dict(), indent=2) + "\n", encoding="utf-8")

    has_fixtures = False
    if fixture_source_root and slice_obj.fixture_relpaths:
        in_dir = repro_dir / "input"
        for rel in slice_obj.fixture_relpaths:
            src = fixture_source_root / rel
            if src.is_file():
                dst = in_dir / rel.removeprefix("input/")
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                has_fixtures = True

    toml_lines = [
        f'# Auto-generated minimal reproducer for {finding["finding_id"]} ({finding["api"]})',
        'sources = ["repro.c"]',
        'main = "void"',
        'text_streams = ["stdout"]',
    ]
    if has_fixtures:
        toml_lines.append('input = "input"')
    toml_path.write_text("\n".join(toml_lines) + "\n", encoding="utf-8", newline="\n")
    return c_path, toml_path, slice_path


def _ddmin_calls(
    prefix_calls: list[CallRecord],
    target_call: CallRecord,
    test_fn: Callable[[list[CallRecord]], bool],
    *,
    max_iterations: int,
    deadline: float,
) -> tuple[list[CallRecord], int]:
    """Zeller's ddmin over optional prefix calls while pinning target_call at the end."""
    current = list(prefix_calls)
    n = 2
    iterations = 0
    while len(current) >= 1 and iterations < max_iterations and time.monotonic() < deadline:
        chunk_size = max(1, (len(current) + n - 1) // n)
        chunks = [current[i:i + chunk_size] for i in range(0, len(current), chunk_size)]
        reduced = False

        # Try keeping a single chunk
        for chunk in chunks:
            if iterations >= max_iterations or time.monotonic() >= deadline:
                break
            if len(chunk) == len(current):
                continue
            iterations += 1
            if test_fn([*chunk, target_call]):
                current = chunk
                n = 2
                reduced = True
                break
        if reduced:
            continue

        # Try removing one chunk (complement)
        for idx in range(len(chunks)):
            if iterations >= max_iterations or time.monotonic() >= deadline:
                break
            complement = [c for j, ch in enumerate(chunks) if j != idx for c in ch]
            iterations += 1
            if test_fn([*complement, target_call]):
                current = complement
                n = max(n - 1, 2)
                reduced = True
                break
        if not reduced:
            if n >= len(current):
                break
            n = min(len(current), n * 2)

    return [*current, target_call], iterations


def generate_repro_for_finding(
    finding: dict[str, Any],
    trace: CanonicalTrace,
    registry: dict,
    repro_root: Path,
    *,
    work_dir: str | None = None,
    guest_cwd: str = "C:\\",
    fixture_source_root: Path | None = None,
    oracle: Callable[[Path, dict[str, Any]], OracleResult] | None = None,
    max_ddmin_iterations: int = 16,
    timeout_seconds: float = 120.0,
) -> ReproResult:
    """Attempt causal slicing, C synthesis, verification, and ddmin with strict error isolation."""
    fid = finding["finding_id"]
    api = finding["api"]
    repro_dir = repro_root / fid
    repro_dir.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    deadline = start + timeout_seconds

    try:
        slice_obj = extract_causal_slice(finding, trace, work_dir=work_dir, guest_cwd=guest_cwd)
        if slice_obj.target_call_index >= 0:
            target_work_dir = trace.calls[slice_obj.target_call_index].work_dir
            if target_work_dir:
                fixture_source_root = Path(target_work_dir)
        slice_path = repro_dir / "slice.json"
        slice_path.write_text(json.dumps(slice_obj.to_dict(), indent=2) + "\n", encoding="utf-8")

        if not slice_obj.calls:
            return ReproResult(
                finding_id=fid,
                api=api,
                status="missing_precondition",
                repro_dir=str(repro_dir),
                slice_json=str(slice_path),
                original_trace_calls=slice_obj.original_trace_calls,
                failure_reasons=slice_obj.warnings or ["Target call could not be located in trace"],
                next_steps=["Inspect raw trace and calls.json for this finding's API and timestamp."],
            )

        # Do NOT emit or verify a bogus reproducer with hardcoded raw handles from another process.
        if slice_obj.missing_handles:
            return ReproResult(
                finding_id=fid,
                api=api,
                status="missing_precondition",
                repro_dir=str(repro_dir),
                slice_json=str(slice_path),
                original_trace_calls=slice_obj.original_trace_calls,
                sliced_calls=len(slice_obj.calls),
                failure_reasons=[
                    f"Unobserved handle origin(s): {', '.join(slice_obj.missing_handles)} "
                    "(cannot synthesize a valid standalone handle without an observed creator call in the trace)"
                ] + slice_obj.warnings,
                next_steps=[
                    "Check whether the handle was inherited (e.g. stdin/stdout/stderr), opened before tracing began, or created by an unregistered/untraced API.",
                ],
            )

        c_source, synth_issues = synthesize_repro_c(
            slice_obj.calls, finding, registry, work_dir=work_dir, guest_cwd=guest_cwd
        )
        if synth_issues or not c_source:
            return ReproResult(
                finding_id=fid,
                api=api,
                status="synthesis_unsupported",
                repro_dir=str(repro_dir),
                slice_json=str(slice_path),
                original_trace_calls=slice_obj.original_trace_calls,
                sliced_calls=len(slice_obj.calls),
                failure_reasons=synth_issues or ["Synthesizer produced empty output"],
                next_steps=["Extend repro.py synthesizer or add explicit struct/param handling in ntapi-policy.json."],
            )

        c_path, toml_path, slice_path = write_repro_bundle(
            repro_dir, c_source, finding, slice_obj, fixture_source_root=fixture_source_root
        )

        # Offline mode (no live Windows DTrace + WANI oracle attached)
        if oracle is None:
            reasons = []
            if slice_obj.missing_handles:
                reasons.append(f"Unobserved handle origins: {', '.join(slice_obj.missing_handles)}")
            reasons.extend(slice_obj.warnings)
            return ReproResult(
                finding_id=fid,
                api=api,
                status="verification_skipped_offline",
                repro_dir=str(repro_dir),
                repro_c=str(c_path),
                repro_toml=str(toml_path),
                slice_json=str(slice_path),
                original_trace_calls=slice_obj.original_trace_calls,
                sliced_calls=len(slice_obj.calls),
                minimized_calls=len(slice_obj.calls),
                failure_reasons=reasons,
                next_steps=[f"Compile and verify {c_path} on Windows with run-pe-diff.ps1."],
            )

        # Step 1: Verify the unminimized causal slice reproduces the finding.
        initial = oracle(repro_dir, finding)
        if not initial.compiled:
            return ReproResult(
                finding_id=fid,
                api=api,
                status="compile_failed",
                repro_dir=str(repro_dir),
                repro_c=str(c_path),
                repro_toml=str(toml_path),
                slice_json=str(slice_path),
                original_trace_calls=slice_obj.original_trace_calls,
                sliced_calls=len(slice_obj.calls),
                failure_reasons=[initial.error or "Generated repro.c failed to compile"],
                next_steps=["Inspect compile_log in diagnostics and repro.c to fix missing typedefs or flags."],
                diagnostics={"compile_log": initial.compile_log},
            )

        if not initial.reproduced:
            reasons = []
            if slice_obj.missing_handles:
                reasons.append(f"Missing handle origin(s): {', '.join(slice_obj.missing_handles)}")
            reasons.extend(slice_obj.warnings)
            if initial.error:
                reasons.append(initial.error)
            if not reasons:
                reasons.append("Compiled reproducer ran cleanly on both Windows and WANI without reproducing the divergence (likely unobserved user-mode state or untraced API precondition)")
            status = "missing_precondition" if slice_obj.missing_handles else "repro_did_not_reproduce"
            return ReproResult(
                finding_id=fid,
                api=api,
                status=status,
                repro_dir=str(repro_dir),
                repro_c=str(c_path),
                repro_toml=str(toml_path),
                slice_json=str(slice_path),
                original_trace_calls=slice_obj.original_trace_calls,
                sliced_calls=len(slice_obj.calls),
                verified_repeats=f"{initial.matched_repeats}/{initial.total_repeats}",
                failure_reasons=reasons,
                next_steps=[
                    "Check slice.json and original trace around target_call_index for untraced setup calls, memory writes, or host environment dependencies.",
                ],
                diagnostics={"run_log": initial.run_log},
            )

        # Step 2: Delta Debugging minimization (call-level + buffer-cap simplification)
        best_calls = list(slice_obj.calls)
        ddmin_iters = 0
        best_buf_cap: int | None = None

        if len(best_calls) > 1 and time.monotonic() < deadline:
            trial_dir = repro_dir / "_ddmin_trial"

            def trial_predicate(candidate_calls: list[CallRecord]) -> bool:
                if trial_dir.exists():
                    shutil.rmtree(trial_dir, ignore_errors=True)
                cand_c, cand_issues = synthesize_repro_c(
                    candidate_calls, finding, registry, work_dir=work_dir, guest_cwd=guest_cwd
                )
                if cand_issues or not cand_c:
                    return False
                cand_slice = CausalSlice(
                    finding_id=fid,
                    target_call_index=slice_obj.target_call_index,
                    calls=candidate_calls,
                    original_trace_calls=slice_obj.original_trace_calls,
                    fixture_relpaths=slice_obj.fixture_relpaths,
                )
                write_repro_bundle(trial_dir, cand_c, finding, cand_slice, fixture_source_root=fixture_source_root)
                res = oracle(trial_dir, finding)
                return res.compiled and res.reproduced

            best_calls, ddmin_iters = _ddmin_calls(
                best_calls[:-1],
                best_calls[-1],
                trial_predicate,
                max_iterations=max_ddmin_iterations,
                deadline=deadline,
            )

            # Stage 2b: Try shrinking oversized output buffers (e.g. 64KB -> 512B -> 128B)
            for cap_try in (512, 128):
                if ddmin_iters >= max_ddmin_iterations or time.monotonic() >= deadline:
                    break
                if trial_dir.exists():
                    shutil.rmtree(trial_dir, ignore_errors=True)
                cand_c, cand_issues = synthesize_repro_c(
                    best_calls, finding, registry, work_dir=work_dir, guest_cwd=guest_cwd, buffer_cap_override=cap_try
                )
                if cand_issues or not cand_c:
                    continue
                ddmin_iters += 1
                cand_slice = CausalSlice(
                    finding_id=fid,
                    target_call_index=slice_obj.target_call_index,
                    calls=best_calls,
                    original_trace_calls=slice_obj.original_trace_calls,
                    fixture_relpaths=slice_obj.fixture_relpaths,
                )
                write_repro_bundle(trial_dir, cand_c, finding, cand_slice, fixture_source_root=fixture_source_root)
                res = oracle(trial_dir, finding)
                if res.compiled and res.reproduced:
                    best_buf_cap = cap_try
                else:
                    break

            if trial_dir.exists():
                shutil.rmtree(trial_dir, ignore_errors=True)

        # Write final best minimized bundle
        final_c, _ = synthesize_repro_c(
            best_calls, finding, registry, work_dir=work_dir, guest_cwd=guest_cwd, buffer_cap_override=best_buf_cap
        )
        final_slice = CausalSlice(
            finding_id=fid,
            target_call_index=slice_obj.target_call_index,
            calls=best_calls,
            original_trace_calls=slice_obj.original_trace_calls,
            missing_handles=slice_obj.missing_handles,
            warnings=slice_obj.warnings,
            fixture_relpaths=slice_obj.fixture_relpaths,
        )
        c_path, toml_path, slice_path = write_repro_bundle(
            repro_dir, final_c, finding, final_slice, fixture_source_root=fixture_source_root
        )

        minimized = (len(best_calls) < len(slice_obj.calls)) or (best_buf_cap is not None) or (len(best_calls) == 1)
        timed_out = time.monotonic() >= deadline and len(best_calls) > 1
        return ReproResult(
            finding_id=fid,
            api=api,
            status="verified_minimized" if minimized and not timed_out else "verified_unminimized",
            repro_dir=str(repro_dir),
            repro_c=str(c_path),
            repro_toml=str(toml_path),
            slice_json=str(slice_path),
            original_trace_calls=slice_obj.original_trace_calls,
            sliced_calls=len(slice_obj.calls),
            minimized_calls=len(best_calls),
            ddmin_iterations=ddmin_iters,
            verified_repeats=f"{initial.matched_repeats}/{initial.total_repeats}",
            diagnostics={"buffer_cap_override": best_buf_cap, "elapsed_sec": round(time.monotonic() - start, 3)},
        )
    except TimeoutError as exc:
        return ReproResult(
            finding_id=fid,
            api=api,
            status="timeout",
            repro_dir=str(repro_dir),
            failure_reasons=[str(exc) or "Reproducer generation timed out"],
            next_steps=["Re-run with a larger repro timeout or inspect retained slice.json."],
        )
    except Exception as exc:  # noqa: BLE001 — strict isolation so report always generates
        return ReproResult(
            finding_id=fid,
            api=api,
            status="synthesis_unsupported",
            repro_dir=str(repro_dir),
            failure_reasons=[f"Unhandled reproducer error: {type(exc).__name__}: {exc}"],
            next_steps=["Inspect retained artifacts in repro directory and stack trace."],
        )
