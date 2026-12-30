#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unified Canonical Trace IR, Tier-2 struct decoder, and handle lineage tracker.

Parses both:
- Pass-2 non-invasive DTrace syscall traces (Option 3A + 3-II)
- WANI run-pe non-invasive export/IAT trampoline JSONL traces (Option 4A)
into one normalized representation for semantic diffing (Option 1A) and causal
reproducer slicing (Option 5A).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import re
import struct
from typing import Any

PSEUDO_HANDLES = {
    0: "H#null",
    0xFFFFFFFFFFFFFFFF: "H#current_process",
    0xFFFFFFFFFFFFFFFE: "H#current_thread",
    0xFFFFFFFFFFFFFFFC: "H#current_process_token",
    0xFFFFFFFFFFFFFFFB: "H#current_thread_token",
    0xFFFFFFFFFFFFFFFA: "H#current_effective_token",
    0xFFFFFFFF: "H#current_process",
    0xFFFFFFFE: "H#current_thread",
}

SUCCESS_OR_PARTIAL_STATUSES = {"00000000", "80000005", "c0000004", "c0000023"}
USER_ADDR_LIMIT = 0x0000800000000000
IN_FLIGHT_EXIT_APIS = {
    "NtTerminateProcess",
    "NtTerminateThread",
    "NtWaitForWorkViaWorkerFactory",
    "NtWaitForSingleObject",
    "NtWaitForMultipleObjects",
    "NtRemoveIoCompletion",
    "NtRemoveIoCompletionEx",
    "NtDelayExecution",
    "NtAlpcSendWaitReceivePort",
}
POINTER_PARAM_KINDS = {
    "handle_out", "object_attributes", "unicode_string", "unicode_string_out",
    "io_status_block", "large_integer", "large_integer_out", "client_id",
    "luid_out", "u8_out", "u16_out", "u32_out", "u32_inout", "u64_out",
    "u64_inout", "ptr_out", "ptr_inout", "in_buffer", "out_buffer", "pointer",
}


def is_kernel_origin_call(raw_args: list[int], spec: dict) -> bool:
    """Detect kernel-origin Zw* calls passing kernel pointers or OBJ_KERNEL_HANDLE."""
    for p in spec["params"]:
        i = p["index"]
        if i >= len(raw_args):
            continue
        raw = raw_args[i]
        if p["kind"] in POINTER_PARAM_KINDS and raw >= USER_ADDR_LIMIT:
            return True
        if p["kind"] == "handle" and ((raw & 0xFFFFFFFFF0000000) == 0xFFFFFFFF80000000):
            return True
    return False


@dataclass
class ParamValue:
    index: int
    name: str
    kind: str
    dir: str
    semantic: str
    raw: int = 0
    value: Any = None
    bytes_hex: str | None = None
    total_len: int = 0
    truncated: bool = False
    fault: bool = False
    skipped: bool = False
    decoded_struct: dict[str, Any] | None = None
    handle_id: str | None = None
    root_handle_id: str | None = None


@dataclass
class HandleInfo:
    handle_id: str
    kind: str
    raw_value: int
    creator_call: int
    creator_api: str
    origin_path: str | None = None
    mutator_calls: list[int] = field(default_factory=list)
    user_calls: list[int] = field(default_factory=list)
    close_call: int | None = None


@dataclass
class CallRecord:
    call_index: int
    seq_key: str
    ts_enter: int
    ts_leave: int
    tid: int
    depth: int
    phase: str
    api: str
    api_id: int
    family: str
    status: str
    ret: int
    async_pending: bool = False
    inputs: list[ParamValue] = field(default_factory=list)
    outputs: list[ParamValue] = field(default_factory=list)
    info_class: int | None = None
    info_class_name: str | None = None
    created_handle: str | None = None
    used_handles: list[str] = field(default_factory=list)
    mutated_handle: str | None = None
    closed_handle: str | None = None
    source_shard: int = 1
    work_dir: str | None = None


@dataclass
class CanonicalTrace:
    side: str
    calls: list[CallRecord] = field(default_factory=list)
    handles: dict[str, HandleInfo] = field(default_factory=dict)
    scope_events: list[dict[str, Any]] = field(default_factory=list)
    main_tid: int | None = None
    incomplete: bool = False
    diagnostics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "side": self.side,
            "main_tid": self.main_tid,
            "incomplete": self.incomplete,
            "diagnostics": self.diagnostics,
            "scope_events": self.scope_events,
            "handles": {k: asdict(v) for k, v in self.handles.items()},
            "calls": [asdict(c) for c in self.calls],
        }


def _mask_scalar(raw: int, c_type: str) -> int:
    t = c_type.strip()
    if t in {"BOOLEAN", "BYTE", "UCHAR", "unsigned char", "char"}:
        return raw & 0xFF
    if t in {"USHORT", "WORD", "LANGID", "short", "unsigned short"}:
        return raw & 0xFFFF
    if any(k in t for k in ("SIZE_T", "ULONG_PTR", "LONG_PTR", "UINT_PTR", "INT_PTR", "ULONGLONG", "LONGLONG", "HANDLE", "PVOID", "*")):
        return raw
    # Windows LLP64: ULONG, DWORD, LONG, ACCESS_MASK, NTSTATUS, int, enums are 32-bit
    return raw & 0xFFFFFFFF


def parse_hex_int(value: Any) -> int:
    if isinstance(value, int):
        return value
    if not isinstance(value, str) or not value:
        return 0
    s = value.strip()
    if s.startswith(("0x", "0X")):
        return int(s, 16)
    try:
        return int(s, 16)
    except ValueError:
        return int(s, 10)


def canonicalize_path(
    raw_path: str | None,
    *,
    work_dir: str | None = None,
    guest_cwd: str = "C:\\",
) -> str | None:
    if raw_path is None:
        return None
    p = raw_path.replace("/", "\\").strip()
    if not p:
        return ""
    low = p.lower()

    # Strip NT Win32 prefix \??\ or \\?\
    for prefix in ("\\??\\", "\\\\?\\"):
        if low.startswith(prefix):
            p = p[len(prefix):]
            low = p.lower()

    # Normalize WANI synthetic volume/image prefixes
    m_vol = re.match(r"^\\device\\wanivolume([a-z])\\?(.*)$", low)
    if m_vol:
        p = f"{m_vol.group(1)}:\\{m_vol.group(2)}"
        low = p.lower()
    elif low.startswith("\\device\\waniimage\\"):
        basename = p.rsplit("\\", 1)[-1].lower()
        return f"$image\\{basename}"
    elif re.match(r"^\\device\\harddiskvolume\d+\\", low):
        # Host NT volume path (e.g. from ProcessImageFileName or FileNameInformation)
        rel_vol = re.sub(r"^\\device\\harddiskvolume\d+", "", low)
        if work_dir:
            wd_norm = work_dir.replace("/", "\\").rstrip("\\").lower()
            wd_no_drive = re.sub(r"^[a-z]:", "", wd_norm)
            if wd_no_drive and rel_vol.startswith(wd_no_drive):
                suffix = rel_vol[len(wd_no_drive):].lstrip("\\")
                return f"$work\\{suffix}" if suffix else "$work"
        if rel_vol.endswith(".exe"):
            return f"$image\\{rel_vol.rsplit('\\', 1)[-1]}"
        return rel_vol

    if work_dir:
        wd = work_dir.replace("/", "\\").rstrip("\\").lower()
        if low == wd:
            return "$work"
        if low.startswith(wd + "\\"):
            return "$work\\" + low[len(wd) + 1:]

    gcwd = guest_cwd.replace("/", "\\").rstrip("\\").lower()
    if gcwd:
        if low == gcwd:
            return "$work"
        if low.startswith(gcwd + "\\"):
            return "$work\\" + low[len(gcwd) + 1:]

    return low


def decode_utf16le(data: bytes) -> str:
    usable = len(data) - (len(data) % 2)
    if usable <= 0:
        return ""
    return data[:usable].decode("utf-16-le", errors="replace").rstrip("\x00")


def decode_struct_bytes(struct_name: str, data: bytes, registry: dict) -> dict[str, Any] | None:
    structs = registry.get("structs", {})
    spec = structs.get(struct_name)
    if not spec or len(data) < spec.get("min_size", 0):
        return None
    fields_out: dict[str, Any] = {}
    raw_ints: dict[str, int] = {}
    for f in spec["fields"]:
        name = f["name"]
        off = f["offset"]
        ftype = f["type"]
        sem = f.get("semantic", "exact")
        val: Any = None
        if ftype == "u8" and off + 1 <= len(data):
            val = struct.unpack_from("<B", data, off)[0]
        elif ftype == "u16" and off + 2 <= len(data):
            val = struct.unpack_from("<H", data, off)[0]
        elif ftype == "u32" and off + 4 <= len(data):
            val = struct.unpack_from("<I", data, off)[0]
        elif ftype == "i32" and off + 4 <= len(data):
            val = struct.unpack_from("<i", data, off)[0]
        elif ftype == "u64" and off + 8 <= len(data):
            val = struct.unpack_from("<Q", data, off)[0]
        elif ftype == "i64" and off + 8 <= len(data):
            val = struct.unpack_from("<q", data, off)[0]
        elif ftype in {"utf16_counted_u16", "utf16_counted_u32"}:
            byte_len = raw_ints.get(f.get("len_field", ""), 0)
            end = min(len(data), off + byte_len)
            val = decode_utf16le(data[off:end]) if off <= len(data) else ""
        if isinstance(val, int):
            raw_ints[name] = val
        fields_out[name] = {"value": val, "semantic": sem}
    return {"struct": struct_name, "fields": fields_out}


def _enrich_struct_decoding(call: CallRecord, api_spec: dict, registry: dict) -> None:
    ic_arg = api_spec.get("info_class_arg", -1)
    ic_table_name = api_spec.get("info_class_table")
    ic_struct_name: str | None = None
    if ic_arg >= 0:
        for p in call.inputs:
            if p.index == ic_arg:
                call.info_class = p.raw & 0xFFFFFFFF
                break
        if call.info_class is not None and ic_table_name:
            table = registry.get("info_classes", {}).get(ic_table_name, {})
            info = table.get(str(call.info_class))
            if info:
                call.info_class_name = info["name"]
                ic_struct_name = info.get("struct")

    param_specs = {p["index"]: p for p in api_spec["params"]}
    for plist in (call.inputs, call.outputs):
        for pv in plist:
            if not pv.bytes_hex:
                continue
            pspec = param_specs.get(pv.index, {})
            struct_name = pspec.get("struct")
            if not struct_name and pspec.get("info_class_arg", -1) >= 0:
                struct_name = ic_struct_name
            if struct_name:
                try:
                    raw_bytes = bytes.fromhex(pv.bytes_hex)
                except ValueError:
                    continue
                decoded = decode_struct_bytes(struct_name, raw_bytes, registry)
                if decoded is not None:
                    pv.decoded_struct = decoded


def assign_handle_lineage(trace: CanonicalTrace, registry: dict) -> None:
    """Map raw OS/WANI HANDLE integers to canonical logical handle IDs (H#1, H#2, ...)."""
    by_name = {a["name"]: a for a in registry["apis"]}
    live: dict[int, str] = {}
    counter = 0

    def resolve_handle(raw: int) -> str:
        if raw in PSEUDO_HANDLES:
            return PSEUDO_HANDLES[raw]
        if raw in live:
            return live[raw]
        return f"H#ext_{raw:x}"

    for call in trace.calls:
        spec = by_name.get(call.api)
        if not spec:
            continue
        used: list[str] = []
        # Resolve input handles & OBJECT_ATTRIBUTES.RootDirectory
        for pv in call.inputs:
            if pv.kind == "handle":
                hid = resolve_handle(pv.raw)
                pv.handle_id = hid
                if hid not in used:
                    used.append(hid)
                if hid in trace.handles:
                    trace.handles[hid].user_calls.append(call.call_index)
            elif pv.kind == "object_attributes" and isinstance(pv.value, dict):
                root_raw = parse_hex_int(pv.value.get("root", 0))
                if root_raw:
                    rhid = resolve_handle(root_raw)
                    pv.root_handle_id = rhid
                    if rhid not in used:
                        used.append(rhid)
                    if rhid in trace.handles:
                        trace.handles[rhid].user_calls.append(call.call_index)
        call.used_handles = used

        # Track mutators
        mut_arg = spec.get("mutates_handle_arg", -1)
        if mut_arg >= 0:
            for pv in call.inputs:
                if pv.index == mut_arg and pv.handle_id:
                    call.mutated_handle = pv.handle_id
                    if pv.handle_id in trace.handles:
                        trace.handles[pv.handle_id].mutator_calls.append(call.call_index)

        # Track handle creation on NT_SUCCESS
        create_arg = spec.get("creates_handle_arg", -1)
        is_success = (int(call.status, 16) & 0x80000000) == 0 if len(call.status) == 8 else False
        if create_arg >= 0 and is_success:
            for pv in call.outputs:
                if pv.index == create_arg and isinstance(pv.value, int) and pv.value != 0:
                    counter += 1
                    hid = f"H#{counter}"
                    pv.handle_id = hid
                    live[pv.value] = hid
                    call.created_handle = hid
                    origin_path = None
                    for inp in call.inputs:
                        if inp.kind == "object_attributes" and isinstance(inp.value, dict):
                            origin_path = inp.value.get("path")
                            break
                    trace.handles[hid] = HandleInfo(
                        handle_id=hid,
                        kind=spec.get("handle_kind") or "object",
                        raw_value=pv.value,
                        creator_call=call.call_index,
                        creator_api=call.api,
                        origin_path=origin_path,
                    )

        # Track handle closure
        close_arg = spec.get("closes_handle_arg", -1)
        if close_arg >= 0 and is_success:
            for pv in call.inputs:
                if pv.index == close_arg:
                    if pv.handle_id and pv.handle_id in trace.handles:
                        trace.handles[pv.handle_id].close_call = call.call_index
                    call.closed_handle = pv.handle_id
                    live.pop(pv.raw, None)


def parse_tracemem_block(lines: list[str], expected_cap: int) -> bytes:
    """Parse DTrace tracemem() hex dump lines into raw bytes."""
    collected = bytearray()
    row_re = re.compile(r"^\s*[0-9a-fA-F]+:\s+((?:[0-9a-fA-F]{2}\s+)+)")
    for line in lines:
        m = row_re.match(line)
        if not m:
            continue
        hex_part = m.group(1).strip()
        # tracemem outputs at most 16 bytes per row before the ASCII column
        tokens = hex_part.split()[:16]
        for tok in tokens:
            if len(tok) == 2:
                collected.append(int(tok, 16))
    if expected_cap >= 0 and len(collected) > expected_cap:
        del collected[expected_cap:]
    return bytes(collected)


def parse_dtrace_capture(
    shard_texts: list[str],
    registry: dict,
    *,
    shard_work_dirs: list[str] | None = None,
) -> CanonicalTrace:
    """Parse one or more Pass-2 DTrace shard traces into a unified CanonicalTrace."""
    if shard_work_dirs is not None and len(shard_work_dirs) != len(shard_texts):
        raise ValueError("Need one working directory per DTrace shard")
    by_name = {a["name"]: a for a in registry["apis"]}
    all_calls: list[CallRecord] = []
    scope_events: list[dict[str, Any]] = []
    incomplete = False
    unpaired_entries = 0
    unpaired_returns = 0
    in_flight_at_exit = 0
    filtered_kernel_calls = 0

    for shard_idx, text in enumerate(shard_texts, start=1):
        entries: dict[str, dict[str, Any]] = {}
        returns: dict[str, dict[str, Any]] = {}
        in_extras: dict[tuple[str, int], dict[str, Any]] = {}
        out_extras: dict[tuple[str, int], dict[str, Any]] = {}

        lines = text.splitlines()
        idx = 0
        while idx < len(lines):
            line = lines[idx].strip()
            idx += 1
            if not line or line == "READY":
                continue
            parts = line.split()
            tag = parts[0]

            if tag == "S" and len(parts) >= 4:
                scope_events.append({
                    "kind": "scope",
                    "source_shard": shard_idx,
                    "ts": int(parts[1]),
                    "tid": int(parts[2]),
                    "phase": parts[3],
                })
                continue
            if tag == "E" and len(parts) >= 6:
                seq_key = f"s{shard_idx}:{parts[1]}"
                ts = int(parts[2])
                tid = int(parts[3])
                depth = int(parts[4])
                api = parts[5]
                raw_args = [int(x, 16) for x in parts[6:]]
                entries[seq_key] = {
                    "seq_key": seq_key,
                    "ts": ts,
                    "tid": tid,
                    "depth": depth,
                    "api": api,
                    "raw_args": raw_args,
                }
            elif tag == "R" and len(parts) >= 8:
                seq_key = f"s{shard_idx}:{parts[1]}"
                returns[seq_key] = {
                    "ts": int(parts[2]),
                    "tid": int(parts[3]),
                    "depth": int(parts[4]),
                    "api": parts[5],
                    "status": parts[6].lower(),
                    "async_pending": parts[7] == "1",
                }
            elif tag == "PI" and len(parts) >= 5:
                seq_key = f"s{shard_idx}:{parts[1]}"
                pidx = int(parts[2])
                sub = parts[3]
                slot = in_extras.setdefault((seq_key, pidx), {})
                if sub == "oa" and len(parts) >= 7:
                    slot["root"] = int(parts[4], 16)
                    slot["attr"] = int(parts[5], 16)
                    slot["name_ptr"] = int(parts[6], 16)
                elif sub == "i64":
                    slot["i64"] = int(parts[4])
                elif sub == "cid" and len(parts) >= 6:
                    slot["cid"] = {"pid": int(parts[4], 16), "tid": int(parts[5], 16)}
                elif sub in {"u64", "u32"}:
                    slot["val"] = int(parts[4], 16)
            elif tag == "PO" and len(parts) >= 5:
                seq_key = f"s{shard_idx}:{parts[1]}"
                pidx = int(parts[2])
                sub = parts[3]
                slot = out_extras.setdefault((seq_key, pidx), {})
                if sub in {"u64", "u32", "u16", "u8"}:
                    slot["val"] = int(parts[4], 16)
                elif sub == "i64":
                    slot["i64"] = int(parts[4])
                elif sub == "luid" and len(parts) >= 6:
                    slot["luid"] = {"low": int(parts[4]), "high": int(parts[5])}
                elif sub == "iosb" and len(parts) >= 6:
                    slot["iosb"] = {"status": parts[4].lower(), "information": int(parts[5])}
            elif tag in {"PM", "PM_IN", "PM_OUT"}:
                if tag == "PM" and len(parts) >= 7:
                    seq_key = f"s{shard_idx}:{parts[1]}"
                    direction = parts[2]
                    pidx = int(parts[3])
                    sub = parts[4]
                    total_len = int(parts[5])
                    cap = int(parts[6])
                elif tag in {"PM_IN", "PM_OUT"} and len(parts) >= 6:
                    seq_key = f"s{shard_idx}:{parts[1]}"
                    direction = "in" if tag == "PM_IN" else "out"
                    pidx = int(parts[2])
                    sub = parts[3]
                    total_len = int(parts[4])
                    cap = int(parts[5])
                else:
                    continue
                mem_lines: list[str] = []
                while idx < len(lines) and lines[idx].strip() != "END_MEM":
                    mem_lines.append(lines[idx])
                    idx += 1
                if idx < len(lines) and lines[idx].strip() == "END_MEM":
                    idx += 1
                raw_bytes = parse_tracemem_block(mem_lines, cap)
                target_map = in_extras if direction == "in" else out_extras
                slot = target_map.setdefault((seq_key, pidx), {})
                if sub in {"oa_path", "us"}:
                    slot["path" if sub == "oa_path" else "str"] = decode_utf16le(raw_bytes)
                    slot["total_len"] = total_len
                    slot["truncated"] = total_len > cap
                else:
                    slot["bytes_hex"] = raw_bytes.hex()
                    slot["total_len"] = total_len
                    slot["truncated"] = total_len > cap

        for seq_key, ent in entries.items():
            spec = by_name.get(ent["api"])
            if not spec:
                continue
            if is_kernel_origin_call(ent["raw_args"], spec):
                filtered_kernel_calls += 1
                continue
            ret = returns.get(seq_key)
            if not ret:
                if ent["api"] in IN_FLIGHT_EXIT_APIS:
                    in_flight_at_exit += 1
                else:
                    unpaired_entries += 1
                    incomplete = True
                continue
            if ret["api"] != ent["api"] or ret["depth"] != ent["depth"]:
                unpaired_entries += 1
                unpaired_returns += 1
                incomplete = True
                continue
            raw_args = ent["raw_args"]
            inputs: list[ParamValue] = []
            outputs: list[ParamValue] = []
            for pspec in spec["params"]:
                i = pspec["index"]
                raw = raw_args[i] if i < len(raw_args) else 0
                if pspec["dir"] in {"in", "inout"}:
                    ex = in_extras.get((seq_key, i), {})
                    pv = ParamValue(
                        index=i,
                        name=pspec["name"],
                        kind=pspec["kind"],
                        dir=pspec["dir"],
                        semantic=pspec.get("semantic", "exact"),
                        raw=raw,
                        total_len=ex.get("total_len", 0),
                        truncated=ex.get("truncated", False),
                        bytes_hex=ex.get("bytes_hex"),
                    )
                    if pspec["kind"] == "object_attributes" and raw:
                        pv.value = {
                            "root": ex.get("root", 0),
                            "attr": ex.get("attr", 0),
                            "path": ex.get("path"),
                        }
                    elif pspec["kind"] in {"unicode_string", "unicode_string_out"} and raw:
                        pv.value = ex.get("str")
                    elif pspec["kind"] == "large_integer" and "i64" in ex:
                        pv.value = ex["i64"]
                    elif pspec["kind"] == "client_id" and "cid" in ex:
                        pv.value = ex["cid"]
                    elif "val" in ex:
                        pv.value = ex["val"]
                    elif pspec["kind"] == "scalar":
                        pv.value = _mask_scalar(raw, pspec.get("c_type", ""))
                    else:
                        pv.value = raw
                    inputs.append(pv)

                if pspec["dir"] in {"out", "inout"}:
                    ex = out_extras.get((seq_key, i), {})
                    pv = ParamValue(
                        index=i,
                        name=pspec["name"],
                        kind=pspec["kind"],
                        dir=pspec["dir"],
                        semantic=pspec.get("semantic", "exact"),
                        raw=raw,
                        total_len=ex.get("total_len", 0),
                        truncated=ex.get("truncated", False),
                        bytes_hex=ex.get("bytes_hex"),
                        skipped=ret["async_pending"] or (ret["status"] not in SUCCESS_OR_PARTIAL_STATUSES and not ex),
                    )
                    if "iosb" in ex:
                        pv.value = ex["iosb"]
                    elif "luid" in ex:
                        pv.value = ex["luid"]
                    elif "i64" in ex:
                        pv.value = ex["i64"]
                    elif "str" in ex:
                        pv.value = ex["str"]
                    elif "val" in ex:
                        pv.value = ex["val"]
                    outputs.append(pv)

            rec = CallRecord(
                call_index=0,
                seq_key=seq_key,
                ts_enter=ent["ts"],
                ts_leave=ret["ts"],
                tid=ent["tid"],
                depth=ent["depth"],
                phase="main",
                api=ent["api"],
                api_id=spec["id"],
                family=spec["family"],
                status=ret["status"],
                ret=int(ret["status"], 16),
                async_pending=ret["async_pending"],
                inputs=inputs,
                outputs=outputs,
                source_shard=shard_idx,
                work_dir=shard_work_dirs[shard_idx - 1] if shard_work_dirs is not None else None,
            )
            _enrich_struct_decoding(rec, spec, registry)
            all_calls.append(rec)

        for seq_key in returns:
            if seq_key not in entries:
                unpaired_returns += 1
                incomplete = True

    all_calls.sort(key=lambda c: (c.ts_enter, c.seq_key))
    # Apply explicit scope phase tagging when scope markers were captured.
    shard_scopes: dict[int, dict[str, int]] = {}
    for event in scope_events:
        shard_scopes.setdefault(event["source_shard"], {}).setdefault(event["phase"], event["ts"])
    if scope_events and any(
        "begin" not in shard_scopes.get(shard_idx, {}) or "end" not in shard_scopes.get(shard_idx, {})
        for shard_idx in range(1, len(shard_texts) + 1)
    ):
        incomplete = True
    for i, c in enumerate(all_calls):
        c.call_index = i
        boundaries = shard_scopes.get(c.source_shard, {})
        begin_ts = boundaries.get("begin")
        end_ts = boundaries.get("end")
        if begin_ts is not None:
            if c.ts_enter < begin_ts:
                c.phase = "init"
            elif end_ts is not None and c.ts_enter > end_ts:
                c.phase = "exit"
            else:
                c.phase = "main"

    main_tid = next((e["tid"] for e in scope_events if e.get("phase") == "begin"), None)
    if main_tid is None and all_calls:
        main_tid = all_calls[0].tid
    trace = CanonicalTrace(
        side="native",
        calls=all_calls,
        scope_events=scope_events,
        main_tid=main_tid,
        incomplete=incomplete,
        diagnostics={
            "shards": len(shard_texts),
            "unpaired_entries": unpaired_entries,
            "unpaired_returns": unpaired_returns,
            "in_flight_at_exit": in_flight_at_exit,
            "filtered_kernel_calls": filtered_kernel_calls,
        },
    )
    assign_handle_lineage(trace, registry)
    return trace


def parse_wani_trace(jsonl_text: str, registry: dict) -> CanonicalTrace:
    """Parse WANI run-pe trampoline JSONL output (Option 4A) into CanonicalTrace."""
    by_name = {a["name"]: a for a in registry["apis"]}
    calls: list[CallRecord] = []
    scopes: list[dict[str, Any]] = []
    parse_errors = 0

    for line in jsonl_text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            parse_errors += 1
            continue
        kind = obj.get("kind")
        if kind == "scope":
            scopes.append(obj)
            continue
        if kind != "call":
            continue
        api_name = obj.get("api", "")
        spec = by_name.get(api_name)
        if not spec:
            continue
        pspec_by_idx = {p["index"]: p for p in spec["params"]}

        def decode_side_params(items: list[dict[str, Any]], is_out: bool) -> list[ParamValue]:
            result: list[ParamValue] = []
            for item in items:
                pidx = int(item["i"])
                pspec = pspec_by_idx.get(pidx)
                if not pspec:
                    continue
                raw = parse_hex_int(item.get("raw", 0))
                pv = ParamValue(
                    index=pidx,
                    name=pspec["name"],
                    kind=pspec["kind"],
                    dir=pspec["dir"],
                    semantic=pspec.get("semantic", "exact"),
                    raw=raw,
                    bytes_hex=item.get("hex"),
                    total_len=int(item.get("total_len", 0)),
                    truncated=bool(item.get("truncated", False)),
                    fault=bool(item.get("fault", False)),
                    skipped=bool(item.get("skipped", False)),
                )
                if pspec["kind"] == "object_attributes" and raw:
                    pv.value = {
                        "root": parse_hex_int(item.get("root", 0)),
                        "attr": parse_hex_int(item.get("attr", 0)),
                        "path": item.get("path"),
                    }
                elif pspec["kind"] == "io_status_block" and "iosb_status" in item:
                    pv.value = {
                        "status": str(item["iosb_status"]).lower(),
                        "information": int(item.get("iosb_info", 0)),
                    }
                elif pspec["kind"] == "luid_out" and "low" in item:
                    pv.value = {"low": int(item["low"]), "high": int(item.get("high", 0))}
                elif pspec["kind"] == "client_id" and "pid" in item:
                    pv.value = {
                        "pid": parse_hex_int(item["pid"]),
                        "tid": parse_hex_int(item.get("tid", 0)),
                    }
                elif "i64" in item:
                    pv.value = int(item["i64"])
                elif "str" in item:
                    pv.value = item["str"]
                elif "val" in item:
                    pv.value = parse_hex_int(item["val"])
                elif not is_out:
                    pv.value = _mask_scalar(raw, pspec.get("c_type", "")) if pspec["kind"] == "scalar" else raw
                result.append(pv)
            return result

        rec = CallRecord(
            call_index=len(calls),
            seq_key=f"w:{obj.get('seq', len(calls))}",
            ts_enter=int(obj.get("ts_enter", 0)),
            ts_leave=int(obj.get("ts_leave", 0)),
            tid=int(obj.get("tid", 0)),
            depth=int(obj.get("depth", 0)) + 1,  # Normalize to 1-based depth matching DTrace
            phase=str(obj.get("phase", "main")),
            api=api_name,
            api_id=spec["id"],
            family=spec["family"],
            status=str(obj.get("status", "00000000")).lower(),
            ret=parse_hex_int(obj.get("ret", 0)),
            async_pending=bool(obj.get("async_pending", False)),
            inputs=decode_side_params(obj.get("in", []), False),
            outputs=decode_side_params(obj.get("out", []), True),
        )
        _enrich_struct_decoding(rec, spec, registry)
        calls.append(rec)

    main_tid = None
    for sc in scopes:
        if sc.get("phase") == "begin":
            main_tid = int(sc["tid"])
            break
    if main_tid is None and calls:
        main_tid = calls[0].tid

    trace = CanonicalTrace(
        side="wani",
        calls=calls,
        scope_events=scopes,
        main_tid=main_tid,
        incomplete=parse_errors > 0,
        diagnostics={"parse_errors": parse_errors, "scope_events": len(scopes)},
    )
    assign_handle_lineage(trace, registry)
    return trace
