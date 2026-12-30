#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Guaranteed structured (report.json) and human-readable (report.md) report generator.

Always emits complete reports regardless of whether capture, diffing, or
minimal reproducer generation succeeded, partially succeeded, or failed.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

REPORT_SCHEMA_VERSION = 2


def build_report_payload(
    *,
    metadata: dict[str, Any],
    diff_result: dict[str, Any] | None,
    repro_results: list[dict[str, Any]],
    capture_diagnostics: dict[str, Any] | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    outcome = "error" if error and not diff_result else (diff_result["outcome"] if diff_result else "error")
    repro_summary = {
        "attempted": len(repro_results),
        "verified_minimized": sum(1 for r in repro_results if r.get("status") == "verified_minimized"),
        "verified_unminimized": sum(1 for r in repro_results if r.get("status") == "verified_unminimized"),
        "failed": sum(
            1 for r in repro_results
            if r.get("status") not in {"verified_minimized", "verified_unminimized", "verification_skipped_offline"}
        ),
        "offline_synthesized": sum(1 for r in repro_results if r.get("status") == "verification_skipped_offline"),
    }
    payload: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "outcome": outcome,
        "error": error,
        "metadata": metadata,
        "capture_diagnostics": capture_diagnostics or {},
        "coverage": diff_result.get("coverage", {}) if diff_result else {},
        "scope_mode": diff_result.get("scope_mode") if diff_result else None,
        "trace_incomplete": diff_result.get("trace_incomplete", True) if diff_result else True,
        "observations": diff_result.get("observations", {}) if diff_result else {},
        "finding_counts": diff_result.get("finding_counts", {"total": 0, "high": 0, "medium": 0, "info": 0}) if diff_result else {"total": 0, "high": 0, "medium": 0, "info": 0},
        "findings": diff_result.get("findings", []) if diff_result else [],
        "reproducer_summary": repro_summary,
        "reproducers": repro_results,
    }
    return payload


def render_markdown_report(payload: dict[str, Any]) -> str:
    lines: list[str] = []
    meta = payload.get("metadata", {})
    cov = payload.get("coverage", {})
    fc = payload.get("finding_counts", {})
    rs = payload.get("reproducer_summary", {})
    diag = payload.get("capture_diagnostics", {})

    lines.append("# NTAPI Differential Testing Report")
    lines.append("")
    lines.append(f"- **Outcome**: `{payload.get('outcome')}`")
    lines.append(f"- **Generated (UTC)**: `{payload.get('generated_at_utc')}`")
    if meta.get("executable"):
        lines.append(f"- **Workload PE**: `{meta['executable']}`")
    if meta.get("backend"):
        lines.append(f"- **WANI Backend**: `{meta['backend']}`")
    if meta.get("repetitions") is not None:
        lines.append(f"- **Repetitions**: `{meta['repetitions']}`")
    if payload.get("scope_mode"):
        lines.append(f"- **Scope Mode**: `{payload['scope_mode']}`")
    lines.append(f"- **Trace Incomplete**: `{payload.get('trace_incomplete')}`")
    if payload.get("error"):
        lines.append(f"- **Pipeline Error**: `{payload['error']}`")
    lines.append("")

    # Capture diagnostics
    if diag:
        lines.append("## Capture Diagnostics")
        lines.append("")
        for key, value in sorted(diag.items()):
            lines.append(f"- **{key}**: `{json.dumps(value, ensure_ascii=False)}`")
        lines.append("")

    # Registered NTAPI Coverage Matrix
    if cov:
        lines.append("## Registered NTAPI Coverage Matrix")
        lines.append("")
        lines.append("| Metric | Count |")
        lines.append("| --- | ---: |")
        for label, key in (
            ("Total Registered NTAPIs", "total_registered"),
            ("Tier-2 (Polymorphic Struct Decoded)", "tier_2"),
            ("Tier-1 (Typed I/O)", "tier_1"),
            ("Tier-0 (Scalar + Status Fallback)", "tier_0"),
            ("Comparable Registered (Syscall + Trampoline)", "comparable_registered"),
            ("Observed on Native Windows (DTrace)", "native_observed_count"),
            ("Observed on WANI (run-pe Trampoline)", "wani_observed_count"),
            ("Observed on Both Sides", "both_observed_count"),
            ("Matched APIs", "matched_count"),
            ("Diverged APIs", "diverged_count"),
            ("Unobserved Comparable APIs", "unobserved_count"),
        ):
            if key in cov:
                lines.append(f"| {label} | {cov[key]} |")
        lines.append("")
        if cov.get("diverged_apis"):
            lines.append(f"**Diverged APIs**: {', '.join(f'`{a}`' for a in cov['diverged_apis'])}")
            lines.append("")

    # Findings Summary
    lines.append("## Differential Findings")
    lines.append("")
    lines.append(
        f"Total: **{fc.get('total', 0)}** "
        f"(High: **{fc.get('high', 0)}**, Medium: **{fc.get('medium', 0)}**, Info: **{fc.get('info', 0)}**)"
    )
    lines.append("")

    findings = payload.get("findings", [])
    repro_by_id = {r["finding_id"]: r for r in payload.get("reproducers", [])}

    if not findings:
        lines.append("No NTAPI divergences detected.")
        lines.append("")
    else:
        lines.append("| ID | Severity | Category | API | Occurrences | Reproducer Status |")
        lines.append("| --- | --- | --- | --- | ---: | --- |")
        for f in findings:
            r = repro_by_id.get(f["finding_id"])
            rstat = r["status"] if r else "not_attempted"
            ic_disp = f"{f['api']} ({f['info_class_name']})" if f.get("info_class_name") else f["api"]
            lines.append(
                f"| `{f['finding_id']}` | `{f['severity']}` | `{f['category']}` | `{ic_disp}` | "
                f"{f.get('occurrence_count', 1)} | `{rstat}` |"
            )
        lines.append("")

        for f in findings:
            lines.append(f"### `{f['finding_id']}` — `{f['api']}` (`{f['category']}`)")
            lines.append("")
            lines.append(f"- **Summary**: {f['summary']}")
            lines.append(f"- **Severity / Family**: `{f['severity']}` / `{f['family']}`")
            lines.append(
                f"- **Call Index (Native / WANI)**: `{f.get('native_call_index')}` / `{f.get('wani_call_index')}`"
            )
            lines.append(
                f"- **NTSTATUS (Native / WANI)**: `0x{f.get('native_status')}` / `0x{f.get('wani_status')}`"
            )
            if f.get("diffs"):
                lines.append("- **Field Diffs**:")
                for d in f["diffs"]:
                    lines.append(
                        f"  - `{d['location']}` (`{d['semantic']}`): native=`{d['native_value']!r}` vs wani=`{d['wani_value']!r}` ({d['reason']})"
                    )
            r = repro_by_id.get(f["finding_id"])
            if r:
                lines.append(f"- **Reproducer Status**: `{r['status']}`")
                lines.append(
                    f"- **Call Reduction**: `{r.get('original_trace_calls', 0)}` (trace) → "
                    f"`{r.get('sliced_calls', 0)}` (slice) → `{r.get('minimized_calls', 0)}` (minimized)"
                )
                if r.get("verified_repeats"):
                    lines.append(f"- **Verification Repeats**: `{r['verified_repeats']}`")
                if r.get("repro_c"):
                    lines.append(f"- **Reproducer Source**: `{r['repro_c']}`")
                if r.get("repro_toml"):
                    lines.append(f"- **Case Config**: `{r['repro_toml']}`")
                if r.get("slice_json"):
                    lines.append(f"- **Causal Slice**: `{r['slice_json']}`")
                if r.get("failure_reasons"):
                    lines.append("- **Failure / Diagnostic Reasons**:")
                    for reason in r["failure_reasons"]:
                        lines.append(f"  - {reason}")
                if r.get("next_steps"):
                    lines.append("- **Suggested Next Steps**:")
                    for step in r["next_steps"]:
                        lines.append(f"  - {step}")
            lines.append("")

    # Reproducer Summary
    lines.append("## Reproducer Generation Summary")
    lines.append("")
    lines.append(
        f"- Attempted: **{rs.get('attempted', 0)}**, "
        f"Verified & Minimized: **{rs.get('verified_minimized', 0)}**, "
        f"Verified (Unminimized): **{rs.get('verified_unminimized', 0)}**, "
        f"Offline Synthesized: **{rs.get('offline_synthesized', 0)}**, "
        f"Failed: **{rs.get('failed', 0)}**"
    )
    lines.append("")
    return "\n".join(lines)


def write_reports(output_dir: Path, payload: dict[str, Any]) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "report.json"
    md_path = output_dir / "report.md"
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
    md_path.write_text(render_markdown_report(payload), encoding="utf-8", newline="\n")
    return json_path, md_path
