#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate non-invasive two-pass Windows DTrace syscall scripts from ntapi-registry.json.

Implements Option 3A (syscall::Nt*:entry/return, zero binary modification) and
Option 3-II (two-pass adaptive discovery + sharded deep I/O capture).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

TOOL = Path(__file__).resolve().parent
DEFAULT_REGISTRY = TOOL / "ntapi-registry.json"
DEFAULT_MAX_CAPTURE = 512
DEFAULT_MAX_STR_BYTES = 512
DEFAULT_MAX_APIS_PER_SHARD = 24
USER_ADDR_LIMIT = "0x0000800000000000ULL"

POINTER_KINDS = {
    "handle_out",
    "object_attributes",
    "unicode_string",
    "unicode_string_out",
    "io_status_block",
    "large_integer",
    "large_integer_out",
    "client_id",
    "luid_out",
    "u8_out",
    "u16_out",
    "u32_out",
    "u32_inout",
    "u64_out",
    "u64_inout",
    "ptr_out",
    "ptr_inout",
    "in_buffer",
    "out_buffer",
    "pointer",
}


def _kernel_origin_expr(api: dict, unknown_args: set[int] | None = None) -> str:
    """Build a D expression detecting kernel-origin Zw* calls (kernel pointers or OBJ_KERNEL_HANDLE)."""
    checks: list[str] = []
    for p in api["params"]:
        expr = _d_arg_expr(p["index"], unknown_args)
        if expr == "0ULL":
            continue
        if p["kind"] in POINTER_KINDS:
            checks.append(f"(({expr}) >= {USER_ADDR_LIMIT})")
        elif p["kind"] == "handle":
            checks.append(
                f"((({expr}) & 0xfffffffff0000000ULL) == 0xffffffff80000000ULL)"
            )
    return " || ".join(checks) if checks else "0"


def load_registry(path: Path = DEFAULT_REGISTRY) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def generate_discovery_script(registered_names: list[str] | None = None) -> str:
    """Pass 1: Lightweight syscall discovery with zero copyin overhead."""
    lines = [
        "/* SPDX-License-Identifier: Apache-2.0 */",
        "/* Pass 1: Non-invasive Windows NTAPI syscall discovery (Option 3A + 3-II). */",
        "/* Arguments: $1 = target PID, $2 = controller PID, $3 = completion event handle. */",
        "#pragma D option quiet",
        "",
        "BEGIN",
        "{",
        '    printf("READY\\n");',
        "}",
        "",
        "syscall::Nt*:entry",
        "/pid == $1/",
        "{",
        "    @hits[probefunc] = count();",
        "}",
        "",
        "syscall::Nt*:return",
        "/pid == $1/",
        "{",
        "    @rets[probefunc, (uint32_t)arg0] = count();",
        "}",
        "",
        "syscall::NtSetEvent:entry",
        "/pid == $2 && (uint64_t)arg0 == (uint64_t)$3/",
        "{",
        "    exit(0);",
        "}",
        "",
        "END",
        "{",
        '    printa("HIT %s %@u\\n", @hits);',
        '    printa("RET %s %08x %@u\\n", @rets);',
        "}",
        "",
    ]
    return "\n".join(lines)


def parse_discovery_output(raw: str) -> dict[str, dict]:
    """Parse Pass 1 discovery trace into {api_name: {'hits': int, 'statuses': {hex8: int}}}."""
    discovered: dict[str, dict] = {}
    hit_re = re.compile(r"^HIT\s+(Nt[A-Za-z0-9_]+)\s+(\d+)\s*$")
    ret_re = re.compile(r"^RET\s+(Nt[A-Za-z0-9_]+)\s+([0-9a-fA-F]{8})\s+(\d+)\s*$")
    for line in raw.splitlines():
        line = line.strip()
        if not line or line == "READY":
            continue
        if m := hit_re.match(line):
            entry = discovered.setdefault(m.group(1), {"hits": 0, "statuses": {}})
            entry["hits"] += int(m.group(2))
        elif m := ret_re.match(line):
            entry = discovered.setdefault(m.group(1), {"hits": 0, "statuses": {}})
            st = m.group(2).lower()
            entry["statuses"][st] = entry["statuses"].get(st, 0) + int(m.group(3))
    return discovered


def _param_complexity(api: dict) -> int:
    score = 1
    for p in api["params"]:
        kind = p["kind"]
        if kind in {"object_attributes", "in_buffer", "out_buffer", "unicode_string", "unicode_string_out"}:
            score += 3
        elif kind not in {"scalar", "handle", "pointer"}:
            score += 1
    return score


def plan_shards(
    registry: dict,
    hit_apis: list[str],
    available_native_probes: set[str] | None = None,
    max_apis_per_shard: int = DEFAULT_MAX_APIS_PER_SHARD,
    max_complexity_per_shard: int = 80,
) -> list[list[dict]]:
    """Partition eligible hit registered NTAPIs into DTrace-safe shards (Option 3-II)."""
    by_name = {api["name"]: api for api in registry["apis"]}
    eligible = []
    for name in sorted(set(hit_apis)):
        api = by_name.get(name)
        if not api:
            continue
        if api["user_mode_only"] or api["control_transfer"]:
            continue
        if available_native_probes is not None and name not in available_native_probes:
            continue
        eligible.append(api)

    shards: list[list[dict]] = []
    current: list[dict] = []
    current_weight = 0
    for api in eligible:
        w = _param_complexity(api)
        if current and (len(current) >= max_apis_per_shard or current_weight + w > max_complexity_per_shard):
            shards.append(current)
            current = []
            current_weight = 0
        current.append(api)
        current_weight += w
    if current:
        shards.append(current)
    return shards


def _d_arg_expr(index: int, unknown_args: set[int] | None = None) -> str:
    if index < 10:
        return f"(uint64_t)arg{index}"
    if unknown_args and index in unknown_args:
        return "0ULL"
    return f"(uint64_t)args[{index}]"


def parse_dtrace_unknown_args(lv_output: str) -> dict[str, set[int]]:
    """Parse `dtrace -lv -n syscall::Nt*:entry` to find args[i] with `(unknown)` types."""
    unknown: dict[str, set[int]] = {}
    current_api: str | None = None
    probe_re = re.compile(r"\bsyscall\s+(Nt[A-Za-z0-9_]+)\s+entry\s*$")
    arg_re = re.compile(r"^\s*args\[(\d+)\]:\s*\(unknown\)\s*$")
    for line in lv_output.splitlines():
        if m := probe_re.search(line):
            current_api = m.group(1)
        elif current_api and (am := arg_re.match(line)):
            unknown.setdefault(current_api, set()).add(int(am.group(1)))
    return unknown


def _emit_unicode_string_dump(
    lines: list[str],
    us_ptr_expr: str,
    tag_prefix: str,
    param_idx: int,
    max_str_bytes: int,
) -> None:
    lines.extend([
        f"    this->us = (uint64_t)({us_ptr_expr});",
        f"    this->us_hdr = (this->us != 0 && this->us < {USER_ADDR_LIMIT}) ? copyin((uintptr_t)this->us, 16) : 0;",
        "    this->us_len = this->us_hdr ? *(uint16_t*)this->us_hdr : 0;",
        "    this->us_buf = this->us_hdr ? *(uint64_t*)((uintptr_t)this->us_hdr + 8) : 0;",
        f"    this->us_cap = this->us_len > {max_str_bytes} ? {max_str_bytes} : this->us_len;",
        f"    this->us_valid = (this->us_buf != 0 && this->us_buf < {USER_ADDR_LIMIT} && this->us_cap > 0) ? 1 : 0;",
        f'    printf("{tag_prefix} %u:%llu {param_idx} us %u %u\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint32_t)this->us_len, (uint32_t)(this->us_valid ? this->us_cap : 0));',
        "    this->us_bytes = this->us_valid ? copyin((uintptr_t)this->us_buf, this->us_cap) : alloca(1);",
        f"    tracemem(this->us_bytes, {max_str_bytes}, this->us_valid ? this->us_cap : 0);",
        '    printf("END_MEM\\n");',
    ])


def _emit_entry_clauses(
    api: dict,
    max_capture: int,
    max_str_bytes: int,
    unknown_args: set[int] | None = None,
) -> list[str]:
    name = api["name"]
    arity = api["arity"]
    lines: list[str] = []

    # Clause 1: Always track depth and detect kernel-mode Zw* origin calls.
    kmode_expr = _kernel_origin_expr(api, unknown_args)
    raw_fmt = " ".join(["%llx"] * arity)
    raw_args = ", ".join(_d_arg_expr(i, unknown_args) for i in range(arity))
    lines.extend([
        f"syscall::{name}:entry",
        "/pid == $1/",
        "{",
        "    self->depth++;",
        f"    self->kmode = (self->depth == 1) ? (({kmode_expr}) ? 1 : 0) : self->kmode;",
        "}",
        "",
        f"syscall::{name}:entry",
        "/pid == $1 && !self->kmode/",
        "{",
        "    self->tseq++;",
        "    self->call_seq[self->depth] = self->tseq;",
        f'    printf("E %u:%llu %llu %u %u {name}' + (f" {raw_fmt}" if arity else "") + '\\n",',
        "        (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint64_t)timestamp, (uint32_t)tid, (uint32_t)self->depth" + (f", {raw_args}" if arity else "") + ");",
        "}",
        "",
    ])

    # Clause 2: Save arguments for outer user-mode call (depth == 1) and capture rich input params.
    save_stmts: list[str] = []
    out_or_inout = [p for p in api["params"] if p["dir"] in {"out", "inout"}]
    referenced = set()
    for p in out_or_inout:
        referenced.add(p["index"])
        if p.get("len_arg", -1) >= 0:
            referenced.add(p["len_arg"])
        if p.get("actual_len_arg", -1) >= 0:
            referenced.add(p["actual_len_arg"])
    for idx in sorted(referenced):
        save_stmts.append(f"    self->a{idx} = {_d_arg_expr(idx, unknown_args)};")
    if save_stmts:
        lines.extend([
            f"syscall::{name}:entry",
            "/pid == $1 && self->depth == 1 && !self->kmode/",
            "{",
            *save_stmts,
            "}",
            "",
        ])

    # Per-parameter guarded input dereference clauses (strict user-mode address bounds keep copyin safe).
    for p in api["params"]:
        if p["dir"] not in {"in", "inout"}:
            continue
        i = p["index"]
        kind = p["kind"]
        if kind in {"scalar", "handle", "pointer"}:
            continue
        arg_expr = _d_arg_expr(i, unknown_args)
        if arg_expr == "0ULL":
            continue
        uptr_pred = f"{arg_expr} != 0 && {arg_expr} < {USER_ADDR_LIMIT}"

        if kind == "object_attributes":
            lines.extend([
                f"syscall::{name}:entry",
                f"/pid == $1 && self->depth == 1 && !self->kmode && {uptr_pred}/",
                "{",
                f"    this->oa = copyin((uintptr_t){arg_expr}, 48);",
                "    this->oa_root = *(uint64_t*)((uintptr_t)this->oa + 8);",
                "    this->oa_name = *(uint64_t*)((uintptr_t)this->oa + 16);",
                "    this->oa_attr = *(uint32_t*)((uintptr_t)this->oa + 24);",
                f'    printf("PI %u:%llu {i} oa %llx %x %llx\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint64_t)this->oa_root, (uint32_t)this->oa_attr, (uint64_t)this->oa_name);',
                "}",
                "",
                f"syscall::{name}:entry",
                f"/pid == $1 && self->depth == 1 && !self->kmode && {uptr_pred}/",
                "{",
                f"    this->oa2 = copyin((uintptr_t){arg_expr}, 48);",
                "    this->oa_name2 = *(uint64_t*)((uintptr_t)this->oa2 + 16);",
                f"    this->us_hdr = (this->oa_name2 != 0 && this->oa_name2 < {USER_ADDR_LIMIT}) ? copyin((uintptr_t)this->oa_name2, 16) : 0;",
                "    this->us_len = this->us_hdr ? *(uint16_t*)this->us_hdr : 0;",
                "    this->us_buf = this->us_hdr ? *(uint64_t*)((uintptr_t)this->us_hdr + 8) : 0;",
                f"    this->us_cap = this->us_len > {max_str_bytes} ? {max_str_bytes} : this->us_len;",
                f"    this->us_valid = (this->us_buf != 0 && this->us_buf < {USER_ADDR_LIMIT} && this->us_cap > 0) ? 1 : 0;",
                f'    printf("PM %u:%llu in {i} oa_path %u %u\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint32_t)this->us_len, (uint32_t)(this->us_valid ? this->us_cap : 0));',
                "    this->us_bytes = this->us_valid ? copyin((uintptr_t)this->us_buf, this->us_cap) : alloca(1);",
                f"    tracemem(this->us_bytes, {max_str_bytes}, this->us_valid ? this->us_cap : 0);",
                '    printf("END_MEM\\n");',
                "}",
                "",
            ])
        elif kind in {"unicode_string", "unicode_string_out"}:
            lines.extend([
                f"syscall::{name}:entry",
                f"/pid == $1 && self->depth == 1 && !self->kmode && {uptr_pred}/",
                "{",
            ])
            _emit_unicode_string_dump(lines, arg_expr, "PM_IN", i, max_str_bytes)
            lines.extend(["}", ""])
        elif kind == "large_integer":
            lines.extend([
                f"syscall::{name}:entry",
                f"/pid == $1 && self->depth == 1 && !self->kmode && {uptr_pred}/",
                "{",
                f"    this->li = *(int64_t*)copyin((uintptr_t){arg_expr}, 8);",
                f'    printf("PI %u:%llu {i} i64 %lld\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (int64_t)this->li);',
                "}",
                "",
            ])
        elif kind == "client_id":
            lines.extend([
                f"syscall::{name}:entry",
                f"/pid == $1 && self->depth == 1 && !self->kmode && {uptr_pred}/",
                "{",
                f"    this->cid = copyin((uintptr_t){arg_expr}, 16);",
                f'    printf("PI %u:%llu {i} cid %llx %llx\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint64_t)*(uint64_t*)this->cid, (uint64_t)*(uint64_t*)((uintptr_t)this->cid + 8));',
                "}",
                "",
            ])
        elif kind in {"ptr_inout", "u64_inout"}:
            lines.extend([
                f"syscall::{name}:entry",
                f"/pid == $1 && self->depth == 1 && !self->kmode && {uptr_pred}/",
                "{",
                f"    this->v64 = *(uint64_t*)copyin((uintptr_t){arg_expr}, 8);",
                f'    printf("PI %u:%llu {i} u64 %llx\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint64_t)this->v64);',
                "}",
                "",
            ])
        elif kind == "u32_inout":
            lines.extend([
                f"syscall::{name}:entry",
                f"/pid == $1 && self->depth == 1 && !self->kmode && {uptr_pred}/",
                "{",
                f"    this->v32 = *(uint32_t*)copyin((uintptr_t){arg_expr}, 4);",
                f'    printf("PI %u:%llu {i} u32 %x\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint32_t)this->v32);',
                "}",
                "",
            ])
        elif kind == "in_buffer":
            len_arg = p.get("len_arg", -1)
            fixed_size = p.get("fixed_size", 0)
            if len_arg >= 0:
                len_a_expr = _d_arg_expr(len_arg, unknown_args)
                len_expr = f"(uint64_t)(uint32_t)({len_a_expr})"
                guard = f"{uptr_pred} && (uint32_t)({len_a_expr}) > 0"
            elif fixed_size > 0:
                len_expr = f"(uint64_t){fixed_size}"
                guard = uptr_pred
            else:
                continue
            lines.extend([
                f"syscall::{name}:entry",
                f"/pid == $1 && self->depth == 1 && !self->kmode && {guard}/",
                "{",
                f"    this->blen = {len_expr};",
                f"    this->bcap = this->blen > {max_capture} ? {max_capture} : this->blen;",
                f'    printf("PM %u:%llu in {i} buf %llu %llu\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint64_t)this->blen, (uint64_t)this->bcap);',
                f"    tracemem(copyin((uintptr_t){arg_expr}, this->bcap), {max_capture}, this->bcap);",
                '    printf("END_MEM\\n");',
                "}",
                "",
            ])
    return lines


def _emit_return_clauses(api: dict, max_capture: int, max_str_bytes: int) -> list[str]:
    name = api["name"]
    async_capable = api.get("async_capable", False)
    lines: list[str] = []

    status_ok_pred = (
        "(((uint32_t)arg0 & 0x80000000) == 0 || (uint32_t)arg0 == 0x80000005 || "
        "(uint32_t)arg0 == 0xc0000004 || (uint32_t)arg0 == 0xc0000023)"
    )
    if async_capable:
        status_ok_pred = f"((uint32_t)arg0 != 0x00000103) && ({status_ok_pred})"

    async_expr = "((uint32_t)arg0 == 0x00000103 ? 1 : 0)" if async_capable else "0"
    lines.extend([
        f"syscall::{name}:return",
        "/pid == $1 && self->depth > 0 && !self->kmode/",
        "{",
        f'    printf("R %u:%llu %llu %u %u {name} %08x %u\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint64_t)timestamp, (uint32_t)tid, (uint32_t)self->depth, (uint32_t)arg0, (uint32_t)({async_expr}));',
        "}",
        "",
    ])

    for p in api["params"]:
        if p["dir"] not in {"out", "inout"}:
            continue
        i = p["index"]
        kind = p["kind"]
        pred = f"/pid == $1 && self->depth == 1 && !self->kmode && self->a{i} != 0 && self->a{i} < {USER_ADDR_LIMIT} && {status_ok_pred}/"

        if kind in {"handle_out", "ptr_out", "ptr_inout", "u64_out", "u64_inout"}:
            lines.extend([
                f"syscall::{name}:return",
                pred,
                "{",
                f"    this->o64 = *(uint64_t*)copyin((uintptr_t)self->a{i}, 8);",
                f'    printf("PO %u:%llu {i} u64 %llx\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint64_t)this->o64);',
                "}",
                "",
            ])
        elif kind in {"u32_out", "u32_inout"}:
            lines.extend([
                f"syscall::{name}:return",
                pred,
                "{",
                f"    this->o32 = *(uint32_t*)copyin((uintptr_t)self->a{i}, 4);",
                f'    printf("PO %u:%llu {i} u32 %x\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint32_t)this->o32);',
                "}",
                "",
            ])
        elif kind == "u16_out":
            lines.extend([
                f"syscall::{name}:return",
                pred,
                "{",
                f"    this->o16 = *(uint16_t*)copyin((uintptr_t)self->a{i}, 2);",
                f'    printf("PO %u:%llu {i} u16 %x\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint32_t)this->o16);',
                "}",
                "",
            ])
        elif kind == "u8_out":
            lines.extend([
                f"syscall::{name}:return",
                pred,
                "{",
                f"    this->o8 = *(uint8_t*)copyin((uintptr_t)self->a{i}, 1);",
                f'    printf("PO %u:%llu {i} u8 %x\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint32_t)this->o8);',
                "}",
                "",
            ])
        elif kind == "large_integer_out":
            lines.extend([
                f"syscall::{name}:return",
                pred,
                "{",
                f"    this->oli = *(int64_t*)copyin((uintptr_t)self->a{i}, 8);",
                f'    printf("PO %u:%llu {i} i64 %lld\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (int64_t)this->oli);',
                "}",
                "",
            ])
        elif kind == "luid_out":
            lines.extend([
                f"syscall::{name}:return",
                pred,
                "{",
                f"    this->oluid = copyin((uintptr_t)self->a{i}, 8);",
                f'    printf("PO %u:%llu {i} luid %u %d\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint32_t)*(uint32_t*)this->oluid, (int32_t)*(int32_t*)((uintptr_t)this->oluid + 4));',
                "}",
                "",
            ])
        elif kind == "io_status_block":
            lines.extend([
                f"syscall::{name}:return",
                pred,
                "{",
                f"    this->iosb = copyin((uintptr_t)self->a{i}, 16);",
                "    this->iosb_st = *(uint32_t*)this->iosb;",
                "    this->iosb_inf = *(uint64_t*)((uintptr_t)this->iosb + 8);",
                f'    printf("PO %u:%llu {i} iosb %08x %llu\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint32_t)this->iosb_st, (uint64_t)this->iosb_inf);',
                "}",
                "",
            ])
        elif kind == "unicode_string_out":
            lines.extend([
                f"syscall::{name}:return",
                pred,
                "{",
            ])
            _emit_unicode_string_dump(lines, f"self->a{i}", "PM_OUT", i, max_str_bytes)
            lines.extend(["}", ""])
        elif kind == "out_buffer":
            len_arg = p.get("len_arg", -1)
            actual_arg = p.get("actual_len_arg", -1)
            fixed_size = p.get("fixed_size", 0)
            len_is_ptr = p.get("len_is_ptr", False)
            actual_from_iosb = p.get("actual_from_iosb", False)

            calc_lines: list[str] = []
            if len_arg >= 0:
                if len_is_ptr:
                    calc_lines.append(
                        f"    this->cap_lim = (self->a{len_arg} != 0 && self->a{len_arg} < {USER_ADDR_LIMIT}) ? (uint64_t)*(uint32_t*)copyin((uintptr_t)self->a{len_arg}, 4) : 0ULL;"
                    )
                else:
                    calc_lines.append(f"    this->cap_lim = (uint64_t)(uint32_t)self->a{len_arg};")
            else:
                calc_lines.append(f"    this->cap_lim = (uint64_t){fixed_size};")

            if actual_arg >= 0:
                if actual_from_iosb:
                    calc_lines.append(
                        f"    this->act = (self->a{actual_arg} != 0 && self->a{actual_arg} < {USER_ADDR_LIMIT}) ? *(uint64_t*)((uintptr_t)copyin((uintptr_t)self->a{actual_arg}, 16) + 8) : this->cap_lim;"
                    )
                else:
                    ref_kind = api["params"][actual_arg]["kind"]
                    if ref_kind in {"u64_out", "u64_inout"}:
                        calc_lines.append(
                            f"    this->act = (self->a{actual_arg} != 0 && self->a{actual_arg} < {USER_ADDR_LIMIT}) ? *(uint64_t*)copyin((uintptr_t)self->a{actual_arg}, 8) : this->cap_lim;"
                        )
                    else:
                        calc_lines.append(
                            f"    this->act = (self->a{actual_arg} != 0 && self->a{actual_arg} < {USER_ADDR_LIMIT}) ? (uint64_t)*(uint32_t*)copyin((uintptr_t)self->a{actual_arg}, 4) : this->cap_lim;"
                        )
                calc_lines.append(
                    "    this->olen = (this->cap_lim > 0 && this->act > this->cap_lim) ? this->cap_lim : this->act;"
                )
            else:
                calc_lines.append("    this->olen = this->cap_lim;")

            calc_lines.append(
                f"    this->ocap = this->olen > {max_capture} ? (uint64_t){max_capture} : (uint64_t)this->olen;"
            )
            lines.extend([
                f"syscall::{name}:return",
                pred,
                "{",
                *calc_lines,
                f'    printf("PM %u:%llu out {i} buf %llu %llu\\n", (uint32_t)tid, (uint64_t)self->call_seq[self->depth], (uint64_t)this->olen, (uint64_t)this->ocap);',
                f"    this->obuf = this->ocap > 0 ? copyin((uintptr_t)self->a{i}, this->ocap) : alloca(1);",
                f"    tracemem(this->obuf, {max_capture}, this->ocap);",
                '    printf("END_MEM\\n");',
                "}",
                "",
            ])

    # Cleanup thread-local slots so dynvarsize does not leak.
    referenced = set()
    for p in api["params"]:
        if p["dir"] in {"out", "inout"}:
            referenced.add(p["index"])
            if p.get("len_arg", -1) >= 0:
                referenced.add(p["len_arg"])
            if p.get("actual_len_arg", -1) >= 0:
                referenced.add(p["actual_len_arg"])
    cleanup = [f"    self->a{idx} = 0;" for idx in sorted(referenced)]
    cleanup.append("    self->kmode = 0;")
    lines.extend([
        f"syscall::{name}:return",
        "/pid == $1 && self->depth == 1/",
        "{",
        *cleanup,
        "}",
        "",
    ])
    lines.extend([
        f"syscall::{name}:return",
        "/pid == $1 && self->depth > 0/",
        "{",
        "    self->call_seq[self->depth] = 0;",
        "    self->depth--;",
        "}",
        "",
    ])
    return lines


def generate_shard_script(
    apis: list[dict],
    max_capture: int = DEFAULT_MAX_CAPTURE,
    max_str_bytes: int = DEFAULT_MAX_STR_BYTES,
    unknown_args_by_api: dict[str, set[int]] | None = None,
    repro_marker_scope: bool = False,
) -> str:
    """Generate one Pass 2 DTrace script covering a shard of registered NTAPIs.

    `repro_marker_scope` is False for user workloads (100% non-invasive) and only
    enabled when verifying auto-generated `repro.exe` to isolate repro calls from
    Windows Loader/CRT noise.
    """
    names = ", ".join(api["name"] for api in apis)
    lines = [
        "/* SPDX-License-Identifier: Apache-2.0 */",
        "/* Pass 2: Generated non-invasive Windows NTAPI I/O capture script (Option 3A + 3-II). */",
        f"/* Shard APIs ({len(apis)}): {names} */",
        "/* Arguments: $1 = target PID, $2 = controller PID, $3 = completion event handle. */",
        "#pragma D option quiet",
        "#pragma D option dynvarsize=16m",
        "",
        "BEGIN",
        "{",
        '    printf("READY\\n");',
        "}",
        "",
    ]
    if repro_marker_scope:
        lines.extend([
            "syscall::NtClose:entry",
            "/pid == $1 && (uint32_t)arg0 == 0xffffd853/",
            "{",
            '    printf("S %llu %u begin\\n", (uint64_t)timestamp, (uint32_t)tid);',
            "}",
            "",
            "syscall::NtClose:entry",
            "/pid == $1 && (uint32_t)arg0 == 0xffffd852/",
            "{",
            '    printf("S %llu %u end\\n", (uint64_t)timestamp, (uint32_t)tid);',
            "}",
            "",
        ])
    for api in apis:
        uargs = unknown_args_by_api.get(api["name"]) if unknown_args_by_api else None
        lines.extend(_emit_entry_clauses(api, max_capture, max_str_bytes, unknown_args=uargs))
        lines.extend(_emit_return_clauses(api, max_capture, max_str_bytes))

    lines.extend([
        "syscall::NtSetEvent:entry",
        "/pid == $2 && (uint64_t)arg0 == (uint64_t)$3/",
        "{",
        "    exit(0);",
        "}",
        "",
    ])
    return "\n".join(lines)


def classify_dtrace_stderr(stderr_text: str) -> dict:
    """Separate fatal DTrace errors/drops from benign invalid-address probe diagnostics."""
    fatal: list[str] = []
    drops = 0
    invalid_address_faults = 0
    other_warnings: list[str] = []
    for raw_line in stderr_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        if "invalid address" in low or "invalid alignment" in low:
            invalid_address_faults += 1
        elif "drop" in low:
            drops += 1
            fatal.append(line)
        elif "failed to compile" in low or "syntax error" in low or "does not match any probes" in low or "error:" in low:
            fatal.append(line)
        else:
            other_warnings.append(line)
    return {
        "has_fatal": bool(fatal),
        "has_drops": drops > 0,
        "drops": drops,
        "invalid_address_faults": invalid_address_faults,
        "fatal_lines": fatal,
        "warnings": other_warnings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    sub = parser.add_subparsers(dest="command", required=True)

    p_disc = sub.add_parser("discovery", help="Emit Pass 1 discovery .d script")
    p_disc.add_argument("--output", type=Path, required=True)

    p_gen = sub.add_parser("capture", help="Emit Pass 2 sharded deep I/O .d scripts")
    p_gen.add_argument("--discovery-log", type=Path, help="Pass 1 output file")
    p_gen.add_argument("--apis", nargs="*", help="Explicit API list (overrides discovery log)")
    p_gen.add_argument("--native-probes", type=Path, help="Optional dtrace -ln syscall::Nt*:return output")
    p_gen.add_argument("--output-dir", type=Path, required=True)
    p_gen.add_argument("--max-per-shard", type=int, default=DEFAULT_MAX_APIS_PER_SHARD)

    args = parser.parse_args()
    reg = load_registry(args.registry)

    if args.command == "discovery":
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(generate_discovery_script(), encoding="ascii", newline="\n")
        return 0

    if args.apis:
        hit_apis = list(args.apis)
    elif args.discovery_log:
        hit_apis = sorted(parse_discovery_output(args.discovery_log.read_text(encoding="ascii", errors="replace")).keys())
    else:
        parser.error("Provide --discovery-log or --apis")

    available = None
    if args.native_probes and args.native_probes.is_file():
        text = args.native_probes.read_text(encoding="ascii", errors="replace")
        available = set(re.findall(r"\b(Nt[A-Za-z0-9_]+)\s+return\s*$", text, re.MULTILINE))

    shards = plan_shards(reg, hit_apis, available, max_apis_per_shard=args.max_per_shard)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    manifest = []
    for idx, shard in enumerate(shards, start=1):
        script_path = args.output_dir / f"capture-shard-{idx}.d"
        script_path.write_text(
            generate_shard_script(shard, max_capture=reg["max_capture_bytes"]),
            encoding="ascii",
            newline="\n",
        )
        manifest.append({
            "shard": idx,
            "script": str(script_path),
            "apis": [api["name"] for api in shard],
        })
    (args.output_dir / "shards.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
