#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Semantic dual-run differential engine for native Windows vs WANI run-pe traces.

Implements Option 1A:
- Aligns registered NTAPI calls across Native (DTrace) and WANI (run-pe trampoline)
- Normalizes handles, pointers, paths, volatile fields, and WANI contract overrides
- Distinguishes input translation mismatches from equivalent-input status/output bugs
- Deduplicates findings and computes full registered NTAPI coverage matrix
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
import hashlib
from typing import Any

from trace_ir import CallRecord, CanonicalTrace, ParamValue, PSEUDO_HANDLES, canonicalize_path


@dataclass
class FieldDiff:
    location: str
    semantic: str
    native_value: Any
    wani_value: Any
    reason: str


@dataclass
class Finding:
    finding_id: str
    category: str  # status_mismatch | output_field_mismatch | output_bytes_mismatch | input_translation_mismatch | call_count_mismatch | native_only | wani_only | unstable
    severity: str  # high | medium | info
    api: str
    family: str
    info_class: int | None
    info_class_name: str | None
    summary: str
    native_call_index: int | None
    wani_call_index: int | None
    native_status: str | None
    wani_status: str | None
    normalized_inputs: dict[str, Any] = field(default_factory=dict)
    diffs: list[FieldDiff] = field(default_factory=list)
    occurrence_count: int = 1
    signature: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["diffs"] = [asdict(x) for x in self.diffs]
        return d


def _normalize_handle_ref(
    handle_id: str | None, raw: int, origin: dict[str, Any] | None = None,
    *, work_dir: str | None = None, guest_cwd: str = "C:\\",
) -> Any:
    if handle_id in PSEUDO_HANDLES.values():
        return handle_id
    if origin:
        if "standard" in origin:
            return origin
        return {
            "creator": origin["creator"],
            "kind": origin["kind"],
            "instance": origin["instance"],
            "path": canonicalize_path(origin["path"], work_dir=origin.get("work_dir") or work_dir, guest_cwd=guest_cwd),
            "root": _normalize_handle_ref(
                origin.get("root_id"), origin.get("root_raw", 0), origin.get("root"),
                work_dir=work_dir, guest_cwd=guest_cwd,
            ),
        }
    return "H#null" if raw == 0 else {"unresolved": f"0x{raw:x}"}


def _normalize_param_value(
    pv: ParamValue,
    *,
    work_dir: str | None = None,
    guest_cwd: str = "C:\\",
) -> Any:
    sem = pv.semantic
    if pv.fault:
        return {"fault": True}
    if pv.skipped:
        return {"skipped": True}
    if sem == "volatile":
        return {"volatile": True, "present": pv.raw != 0 or pv.value is not None}
    if sem == "contract_override":
        return {"contract_override": True, "value": pv.value}
    if sem == "ptr_shape":
        val = pv.value if isinstance(pv.value, int) else pv.raw
        return {
            "non_null": bool(val),
            "page_aligned": bool(val and (val & 0xFFF) == 0),
        }
    if sem == "handle_ref":
        if pv.kind == "handle_out":
            return {"non_null": bool(pv.value)} if isinstance(pv.value, int) else {"captured": False}
        return _normalize_handle_ref(pv.handle_id, pv.raw, pv.handle_origin, work_dir=work_dir, guest_cwd=guest_cwd)
    if pv.kind == "object_attributes":
        if not pv.raw or not isinstance(pv.value, dict):
            return None
        return {
            "root": _normalize_handle_ref(pv.root_handle_id, pv.value.get("root", 0), pv.root_handle_origin,
                                          work_dir=work_dir, guest_cwd=guest_cwd),
            "attr": pv.value.get("attr", 0),
            "path": canonicalize_path(pv.value.get("path"), work_dir=work_dir, guest_cwd=guest_cwd),
        }
    if pv.kind in {"unicode_string", "unicode_string_out"}:
        if not pv.raw:
            return None
        if sem == "path_canonical":
            return canonicalize_path(str(pv.value or ""), work_dir=work_dir, guest_cwd=guest_cwd)
        return str(pv.value or "")
    if pv.kind == "io_status_block":
        return pv.value
    if pv.decoded_struct:
        out_fields = {}
        for fname, fdata in pv.decoded_struct["fields"].items():
            fsem = fdata["semantic"]
            fval = fdata["value"]
            if fsem == "volatile":
                out_fields[fname] = {"volatile": True, "nonzero": bool(fval)}
            elif fsem == "contract_override":
                out_fields[fname] = {"contract_override": True, "present": fval is not None}
            elif fsem == "ptr_shape":
                out_fields[fname] = {"non_null": bool(fval)}
            elif fsem == "path_canonical":
                if isinstance(fval, str):
                    out_fields[fname] = canonicalize_path(fval, work_dir=work_dir, guest_cwd=guest_cwd)
                else:
                    out_fields[fname] = {"path_len": True}
            else:
                out_fields[fname] = fval
        return {"struct": pv.decoded_struct["struct"], "fields": out_fields}
    if pv.bytes_hex is not None:
        return {"len": pv.total_len, "hex": pv.bytes_hex, "truncated": pv.truncated}
    return pv.value


def compare_param_lists(
    native_params: list[ParamValue],
    wani_params: list[ParamValue],
    prefix: str,
    *,
    work_dir: str | None = None,
    native_work_dir: str | None = None,
    guest_cwd: str = "C:\\",
    path_length_param_indices: set[int] | None = None,
) -> list[FieldDiff]:
    diffs: list[FieldDiff] = []
    n_by_idx = {p.index: p for p in native_params}
    w_by_idx = {p.index: p for p in wani_params}
    pl_indices = path_length_param_indices or set()
    for idx in sorted(n_by_idx.keys() | w_by_idx.keys()):
        np = n_by_idx.get(idx)
        wp = w_by_idx.get(idx)
        if np is None or wp is None:
            continue
        if np.semantic in {"volatile", "contract_override"}:
            continue
        if np.skipped and wp.skipped:
            continue
        loc = f"{prefix}[{idx}]({np.name})"

        # Path-returning InfoClasses (e.g. ProcessImageFileName) produce host-length-dependent
        # ReturnLength / IO_STATUS_BLOCK.Information; compare structural validity (nonzero), not exact host bytes.
        if prefix == "out" and idx in pl_indices:
            if np.kind == "io_status_block" and isinstance(np.value, dict) and isinstance(wp.value, dict):
                if np.value.get("status") != wp.value.get("status"):
                    diffs.append(FieldDiff(f"{loc}.Status", "exact", np.value.get("status"), wp.value.get("status"), "IOSB status differs"))
                n_nz = bool(np.value.get("information", 0))
                w_nz = bool(wp.value.get("information", 0))
                if n_nz != w_nz:
                    diffs.append(FieldDiff(f"{loc}.Information", "path_length", n_nz, w_nz, "path byte-length non-zero mismatch"))
                continue
            n_val = np.value if isinstance(np.value, int) else 0
            w_val = wp.value if isinstance(wp.value, int) else 0
            if (n_val > 0) != (w_val > 0):
                diffs.append(FieldDiff(loc, "path_length", n_val, w_val, "path required-length non-zero mismatch"))
            continue

        # Struct-level field-by-field comparison (Tier-2)
        if np.decoded_struct and wp.decoded_struct and np.decoded_struct["struct"] == wp.decoded_struct["struct"]:
            sname = np.decoded_struct["struct"]
            n_fields = np.decoded_struct["fields"]
            w_fields = wp.decoded_struct["fields"]
            for fname in n_fields:
                if fname not in w_fields:
                    continue
                fsem = n_fields[fname]["semantic"]
                if fsem in {"volatile", "contract_override"}:
                    continue
                nv = n_fields[fname]["value"]
                wv = w_fields[fname]["value"]
                if fsem == "ptr_shape":
                    if bool(nv) != bool(wv):
                        diffs.append(FieldDiff(f"{loc}.{sname}.{fname}", fsem, bool(nv), bool(wv), "pointer nullness differs"))
                elif fsem == "path_canonical":
                    if isinstance(nv, str) and isinstance(wv, str):
                        cn = canonicalize_path(nv, work_dir=native_work_dir or work_dir, guest_cwd=guest_cwd)
                        cw = canonicalize_path(wv, work_dir=work_dir, guest_cwd=guest_cwd)
                        if cn != cw:
                            diffs.append(FieldDiff(f"{loc}.{sname}.{fname}", fsem, cn, cw, "canonical path differs"))
                else:
                    if nv != wv:
                        diffs.append(FieldDiff(f"{loc}.{sname}.{fname}", fsem, nv, wv, "field value differs"))
            continue

        nn = _normalize_param_value(np, work_dir=native_work_dir or work_dir, guest_cwd=guest_cwd)
        wn = _normalize_param_value(wp, work_dir=work_dir, guest_cwd=guest_cwd)
        if nn != wn:
            reason = "buffer bytes differ" if np.bytes_hex is not None else "normalized value differs"
            diffs.append(FieldDiff(loc, np.semantic, nn, wn, reason))
    return diffs


def _bucket_key(call: CallRecord) -> tuple[str, int | None]:
    return (call.api, call.info_class)


def _path_length_param_indices(call: CallRecord, spec: dict, registry: dict) -> set[int]:
    table = registry.get("info_classes", {}).get(spec.get("info_class_table"), {})
    info = table.get(str(call.info_class), {})
    if not info.get("path_length_dependent"):
        return set()
    return {p["actual_len_arg"] for p in spec["params"] if p.get("actual_len_arg", -1) >= 0}


def _filter_calls(trace: CanonicalTrace, *, phases: set[str] | None, outer_only: bool) -> list[CallRecord]:
    out = []
    for c in trace.calls:
        if c.dependency_only:
            continue
        if outer_only and c.depth > 1:
            continue
        if phases and c.phase not in phases:
            continue
        out.append(c)
    return out


def _make_finding_id(sig: str) -> str:
    return "F-" + hashlib.sha256(sig.encode("utf-8")).hexdigest()[:10]


def _input_summary(call: CallRecord, *, work_dir: str | None, guest_cwd: str) -> dict[str, Any]:
    return {
        f"{p.index}:{p.name}": _normalize_param_value(p, work_dir=call.work_dir or work_dir, guest_cwd=guest_cwd)
        for p in call.inputs
    }


def _align_bucket(
    native_calls: list[CallRecord],
    wani_calls: list[CallRecord],
    *,
    work_dir: str | None,
    guest_cwd: str,
) -> list[tuple[CallRecord | None, CallRecord | None, list[FieldDiff]]]:
    """Align calls within one (api, info_class) bucket preferring equivalent inputs."""
    if len(native_calls) == len(wani_calls):
        pairs = []
        for nc, wc in zip(native_calls, wani_calls):
            in_diffs = compare_param_lists(nc.inputs, wc.inputs, "in", work_dir=work_dir, native_work_dir=nc.work_dir, guest_cwd=guest_cwd)
            pairs.append((nc, wc, in_diffs))
        return pairs

    # When native includes full-process loader calls and WANI is main-scoped,
    # iterate over the smaller list (typically WANI main calls) and prefer exact
    # normalized-input + status matches before falling back to mismatching calls.
    if len(wani_calls) < len(native_calls):
        used_n: set[int] = set()
        pairs: list[tuple[CallRecord | None, CallRecord | None, list[FieldDiff]]] = []
        for wc in wani_calls:
            best_i = None
            best_key = None
            best_diffs: list[FieldDiff] = []
            for i, nc in enumerate(native_calls):
                if i in used_n:
                    continue
                d = compare_param_lists(nc.inputs, wc.inputs, "in", work_dir=work_dir, native_work_dir=nc.work_dir, guest_cwd=guest_cwd)
                rank = (len(d), 0 if nc.status == wc.status else 1, i)
                if best_key is None or rank < best_key:
                    best_key = rank
                    best_i = i
                    best_diffs = d
                    if rank[0] == 0 and rank[1] == 0:
                        break
            if best_i is not None:
                used_n.add(best_i)
                pairs.append((native_calls[best_i], wc, best_diffs))
            else:
                pairs.append((None, wc, []))
        return pairs

    # Otherwise match each native call against best WANI call.
    used_w: set[int] = set()
    pairs = []
    for nc in native_calls:
        best_j = None
        best_key = None
        best_diffs: list[FieldDiff] = []
        for j, wc in enumerate(wani_calls):
            if j in used_w:
                continue
            d = compare_param_lists(nc.inputs, wc.inputs, "in", work_dir=work_dir, native_work_dir=nc.work_dir, guest_cwd=guest_cwd)
            rank = (len(d), 0 if nc.status == wc.status else 1, j)
            if best_key is None or rank < best_key:
                best_key = rank
                best_j = j
                best_diffs = d
                if rank[0] == 0 and rank[1] == 0:
                    break
        if best_j is not None:
            used_w.add(best_j)
            pairs.append((nc, wani_calls[best_j], best_diffs))
        else:
            pairs.append((nc, None, []))
    for j, wc in enumerate(wani_calls):
        if j not in used_w:
            pairs.append((None, wc, []))
    return pairs


def compare_traces(
    native_runs: list[CanonicalTrace],
    wani_runs: list[CanonicalTrace],
    registry: dict,
    *,
    work_dir: str | None = None,
    guest_cwd: str = "C:\\",
    phases: set[str] | None = None,
    ignore_apis: set[str] | None = None,
    observations: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare native DTrace runs against WANI run-pe trampoline runs (Option 1A)."""
    if not native_runs or not wani_runs:
        raise ValueError("Need at least one native trace and one WANI trace")

    ignored = set(ignore_apis or ())
    native_primary = native_runs[0]
    wani_primary = wani_runs[0]

    # Enforce scope symmetry: only filter to `main` when BOTH sides captured explicit
    # scope boundaries; otherwise compare full-process vs full-process symmetrically.
    native_has_scope = any(e.get("phase") == "begin" for e in native_primary.scope_events)
    wani_has_scope = any(e.get("phase") == "begin" for e in wani_primary.scope_events)
    if phases is not None:
        native_phases = phases if native_has_scope else None
        wani_phases = phases if wani_has_scope else None
        scope_mode = "explicit"
    elif native_has_scope and wani_has_scope:
        native_phases = {"main"}
        wani_phases = {"main"}
        scope_mode = "symmetric_main"
    else:
        native_phases = None
        wani_phases = None
        scope_mode = "symmetric_full_process"

    n_calls = [c for c in _filter_calls(native_primary, phases=native_phases, outer_only=True) if c.api not in ignored]
    w_calls = [c for c in _filter_calls(wani_primary, phases=wani_phases, outer_only=True) if c.api not in ignored]
    api_specs = {a["name"]: a for a in registry["apis"]}

    # Check status and normalized I/O across repeats before using the first run.
    def run_call_bag(trace: CanonicalTrace, use_phases: set[str] | None) -> dict[tuple[str, int | None], list[CallRecord]]:
        bag: dict[tuple[str, int | None], list[CallRecord]] = defaultdict(list)
        for c in _filter_calls(trace, phases=use_phases, outer_only=True):
            if c.api not in ignored:
                bag[_bucket_key(c)].append(c)
        return dict(bag)

    def calls_changed(first: list[CallRecord], repeated: list[CallRecord]) -> bool:
        if len(first) != len(repeated):
            return True
        for original, current in zip(first, repeated):
            if (original.status, original.async_pending) != (current.status, current.async_pending):
                return True
            for prefix, before, after in (
                ("in", original.inputs, current.inputs),
                ("out", original.outputs, current.outputs),
            ):
                if {p.index for p in before} != {p.index for p in after}:
                    return True
                if compare_param_lists(
                    before, after, prefix,
                    native_work_dir=original.work_dir or work_dir,
                    work_dir=current.work_dir or work_dir,
                    guest_cwd=guest_cwd,
                    path_length_param_indices=_path_length_param_indices(original, api_specs[original.api], registry),
                ):
                    return True
        return False

    n_bags = [run_call_bag(t, native_phases) for t in native_runs]
    w_bags = [run_call_bag(t, wani_phases) for t in wani_runs]
    unstable_buckets: set[tuple[str, int | None]] = set()
    all_keys = set().union(*(b.keys() for b in n_bags), *(b.keys() for b in w_bags))
    for k in all_keys:
        n_vals = [b.get(k, []) for b in n_bags]
        w_vals = [b.get(k, []) for b in w_bags]
        if any(calls_changed(n_vals[0], v) for v in n_vals[1:]) or any(calls_changed(w_vals[0], v) for v in w_vals[1:]):
            unstable_buckets.add(k)

    n_buckets: dict[tuple[str, int | None], list[CallRecord]] = defaultdict(list)
    w_buckets: dict[tuple[str, int | None], list[CallRecord]] = defaultdict(list)
    for c in n_calls:
        n_buckets[_bucket_key(c)].append(c)
    for c in w_calls:
        w_buckets[_bucket_key(c)].append(c)

    by_sig: dict[str, Finding] = {}
    matched_apis: set[str] = set()
    diverged_apis: set[str] = set()

    def record_finding(f: Finding) -> None:
        if f.signature in by_sig:
            by_sig[f.signature].occurrence_count += 1
        else:
            f.finding_id = _make_finding_id(f.signature)
            by_sig[f.signature] = f

    comparable_apis = {
        a["name"] for a in registry["apis"]
        if not a["user_mode_only"] and not a["control_transfer"] and not a["skip_trampoline"]
    }

    for key in sorted(n_buckets.keys() | w_buckets.keys(), key=lambda x: (x[0], -1 if x[1] is None else x[1])):
        api_name, info_class = key
        if api_name not in comparable_apis:
            continue
        spec = api_specs[api_name]
        nc_list = n_buckets.get(key, [])
        wc_list = w_buckets.get(key, [])
        ic_name = (nc_list[0].info_class_name if nc_list else None) or (wc_list[0].info_class_name if wc_list else None)

        if key in unstable_buckets:
            sig = f"unstable|{api_name}|{info_class}"
            record_finding(Finding(
                finding_id="",
                category="unstable",
                severity="info",
                api=api_name,
                family=spec["family"],
                info_class=info_class,
                info_class_name=ic_name,
                summary=f"{api_name} returned unstable results across repeated runs",
                native_call_index=nc_list[0].call_index if nc_list else None,
                wani_call_index=wc_list[0].call_index if wc_list else None,
                native_status=nc_list[0].status if nc_list else None,
                wani_status=wc_list[0].status if wc_list else None,
                signature=sig,
            ))
            continue

        if nc_list and not wc_list:
            sig = f"native_only|{api_name}|{info_class}"
            record_finding(Finding(
                finding_id="",
                category="native_only",
                severity="medium",
                api=api_name,
                family=spec["family"],
                info_class=info_class,
                info_class_name=ic_name,
                summary=f"{api_name} called {len(nc_list)}x on native Windows but 0x on WANI",
                native_call_index=nc_list[0].call_index,
                wani_call_index=None,
                native_status=nc_list[0].status,
                wani_status=None,
                normalized_inputs=_input_summary(nc_list[0], work_dir=work_dir, guest_cwd=guest_cwd),
                signature=sig,
            ))
            continue

        if wc_list and not nc_list:
            sig = f"wani_only|{api_name}|{info_class}"
            record_finding(Finding(
                finding_id="",
                category="wani_only",
                severity="medium",
                api=api_name,
                family=spec["family"],
                info_class=info_class,
                info_class_name=ic_name,
                summary=f"{api_name} called {len(wc_list)}x on WANI but 0x on native Windows",
                native_call_index=None,
                wani_call_index=wc_list[0].call_index,
                native_status=None,
                wani_status=wc_list[0].status,
                normalized_inputs=_input_summary(wc_list[0], work_dir=work_dir, guest_cwd=guest_cwd),
                signature=sig,
            ))
            continue

        bucket_had_diff = False
        if len(nc_list) != len(wc_list):
            sig = f"call_count_mismatch|{api_name}|{info_class}|{len(nc_list)}|{len(wc_list)}"
            record_finding(Finding(
                finding_id="",
                category="call_count_mismatch",
                severity="medium",
                api=api_name,
                family=spec["family"],
                info_class=info_class,
                info_class_name=ic_name,
                summary=f"{api_name} call count differs: native={len(nc_list)} vs wani={len(wc_list)}",
                native_call_index=nc_list[0].call_index,
                wani_call_index=wc_list[0].call_index,
                native_status=nc_list[0].status,
                wani_status=wc_list[0].status,
                signature=sig,
            ))

        for nc, wc, in_diffs in _align_bucket(nc_list, wc_list, work_dir=work_dir, guest_cwd=guest_cwd):
            if nc is None or wc is None:
                continue
            if in_diffs:
                bucket_had_diff = True
                sig = f"input_translation_mismatch|{api_name}|{info_class}|" + ",".join(
                    f"{d.location}:{d.native_value}->{d.wani_value}" for d in in_diffs
                )
                record_finding(Finding(
                    finding_id="",
                    category="input_translation_mismatch",
                    severity="medium",
                    api=api_name,
                    family=spec["family"],
                    info_class=info_class,
                    info_class_name=ic_name,
                    summary=f"{api_name} received different normalized inputs ({len(in_diffs)} param(s))",
                    native_call_index=nc.call_index,
                    wani_call_index=wc.call_index,
                    native_status=nc.status,
                    wani_status=wc.status,
                    normalized_inputs=_input_summary(nc, work_dir=work_dir, guest_cwd=guest_cwd),
                    diffs=in_diffs,
                    signature=sig,
                ))
                # If inputs diverged, status/output differences may be downstream of Wine translation;
                # do not conflate with equivalent-input NTAPI bugs.
                continue

            if nc.status != wc.status:
                bucket_had_diff = True
                diverged_apis.add(api_name)
                sig = f"status_mismatch|{api_name}|{info_class}|{nc.status}|{wc.status}"
                record_finding(Finding(
                    finding_id="",
                    category="status_mismatch",
                    severity="high",
                    api=api_name,
                    family=spec["family"],
                    info_class=info_class,
                    info_class_name=ic_name,
                    summary=f"{api_name}({ic_name or ''}) status mismatch: native=0x{nc.status} vs wani=0x{wc.status}",
                    native_call_index=nc.call_index,
                    wani_call_index=wc.call_index,
                    native_status=nc.status,
                    wani_status=wc.status,
                    normalized_inputs=_input_summary(nc, work_dir=work_dir, guest_cwd=guest_cwd),
                    diffs=[FieldDiff("return.NTSTATUS", "exact", f"0x{nc.status}", f"0x{wc.status}", "NTSTATUS differs")],
                    signature=sig,
                ))
                continue

            if nc.async_pending or wc.async_pending:
                continue

            out_diffs = compare_param_lists(
                nc.outputs,
                wc.outputs,
                "out",
                work_dir=work_dir,
                native_work_dir=nc.work_dir,
                guest_cwd=guest_cwd,
                path_length_param_indices=_path_length_param_indices(nc, spec, registry),
            )
            if out_diffs:
                bucket_had_diff = True
                diverged_apis.add(api_name)
                is_bytes_only = all(d.reason == "buffer bytes differ" for d in out_diffs)
                cat = "output_bytes_mismatch" if is_bytes_only else "output_field_mismatch"
                sig = f"{cat}|{api_name}|{info_class}|" + ",".join(
                    f"{d.location}:{d.native_value}->{d.wani_value}" for d in out_diffs
                )
                first_diff = out_diffs[0]
                record_finding(Finding(
                    finding_id="",
                    category=cat,
                    severity="high",
                    api=api_name,
                    family=spec["family"],
                    info_class=info_class,
                    info_class_name=ic_name,
                    summary=(
                        f"{api_name}({ic_name or ''}) output mismatch at {first_diff.location}: "
                        f"native={first_diff.native_value!r} vs wani={first_diff.wani_value!r}"
                    ),
                    native_call_index=nc.call_index,
                    wani_call_index=wc.call_index,
                    native_status=nc.status,
                    wani_status=wc.status,
                    normalized_inputs=_input_summary(nc, work_dir=work_dir, guest_cwd=guest_cwd),
                    diffs=out_diffs,
                    signature=sig,
                ))

        if not bucket_had_diff:
            matched_apis.add(api_name)

    findings = sorted(
        by_sig.values(),
        key=lambda f: ({"high": 0, "medium": 1, "info": 2}[f.severity], f.api, f.finding_id),
    )

    native_observed = sorted({c.api for c in n_calls})
    wani_observed = sorted({c.api for c in w_calls})
    both_observed = sorted(set(native_observed) & set(wani_observed))
    incomplete = any(t.incomplete for t in native_runs) or any(t.incomplete for t in wani_runs)

    high_findings = [f for f in findings if f.severity == "high"]
    medium_findings = [f for f in findings if f.severity == "medium"]
    obs_diff = bool(observations and any(v.get("verdict") == "difference" for v in observations.values()))
    invalid_observations = bool(observations and any(
        v.get("verdict") in {"unstable", "instrumentation_difference"} for v in observations.values()
    ))

    if invalid_observations:
        outcome = "inconclusive"
    elif high_findings or obs_diff:
        outcome = "difference"
    elif incomplete or unstable_buckets:
        outcome = "inconclusive"
    elif medium_findings:
        outcome = "path_difference"
    elif not both_observed:
        outcome = "inconclusive"
    else:
        outcome = "match"

    coverage = {
        "total_registered": registry["summary"]["total_registered"],
        "tier_0": registry["summary"]["tier_0"],
        "tier_1": registry["summary"]["tier_1"],
        "tier_2": registry["summary"]["tier_2"],
        "comparable_registered": len(comparable_apis),
        "native_observed_count": len(native_observed),
        "wani_observed_count": len(wani_observed),
        "both_observed_count": len(both_observed),
        "matched_count": len(matched_apis - diverged_apis),
        "diverged_count": len(diverged_apis),
        "native_observed": native_observed,
        "wani_observed": wani_observed,
        "matched_apis": sorted(matched_apis - diverged_apis),
        "diverged_apis": sorted(diverged_apis),
        "unobserved_count": len(comparable_apis - (set(native_observed) | set(wani_observed))),
    }

    return {
        "outcome": outcome,
        "scope_mode": scope_mode,
        "trace_incomplete": incomplete,
        "coverage": coverage,
        "observations": observations or {},
        "findings": [f.to_dict() for f in findings],
        "finding_counts": {
            "total": len(findings),
            "high": len(high_findings),
            "medium": len(medium_findings),
            "info": sum(1 for f in findings if f.severity == "info"),
        },
    }
