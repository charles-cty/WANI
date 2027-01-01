#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Non-invasive x64 PE NTAPI I/O differential harness (1A + 2B + 3A/3-II + 4A + 5A).

Supports:
- `run`: Live Windows x64 dual-run comparing unmodified PE on native Windows
  (two-pass non-invasive DTrace syscall capture) vs `wani run-pe --ntapi-trace`
  (loader export/IAT trampoline), followed by causal-slice minimal C reproducer
  generation + ddmin + guaranteed report.json/report.md.
- `analyze`: Offline analysis, semantic diff, C reproducer synthesis, and
  guaranteed report generation from previously captured native & WANI traces.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any

TOOL = Path(__file__).resolve().parent
if str(TOOL) not in sys.path:
    sys.path.insert(0, str(TOOL))

import differ
import dtrace_gen
import report as report_mod
import repro as repro_mod
import trace_ir


def _digest_bytes(data: bytes) -> dict[str, Any]:
    return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def _prepare_workdir(directory: Path, input_fixture: Path | None) -> None:
    in_dir = directory / "input"
    out_dir = directory / "output"
    if input_fixture and input_fixture.is_dir():
        fixture = input_fixture.resolve()
        for path in (in_dir.resolve(), out_dir.resolve()):
            if fixture == path or fixture in path.parents or path in fixture.parents:
                raise ValueError("Input fixture must be separate from the run input and output directories")
    directory.mkdir(parents=True, exist_ok=True)
    # Keep capture scripts and logs, but restore workload state for each attempt.
    for path in (in_dir, out_dir):
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.exists():
            shutil.rmtree(path)
    if input_fixture and input_fixture.is_dir():
        shutil.copytree(input_fixture, in_dir)
    else:
        in_dir.mkdir()
    out_dir.mkdir()


def _observe_run(directory: Path, exit_code: int) -> dict[str, Any]:
    stdout_bytes = (directory / "stdout.bin").read_bytes() if (directory / "stdout.bin").is_file() else b""
    stderr_bytes = (directory / "stderr.bin").read_bytes() if (directory / "stderr.bin").is_file() else b""
    out_dir = directory / "output"
    files = {}
    if out_dir.is_dir():
        for p in sorted(out_dir.rglob("*")):
            if p.is_file():
                files[p.relative_to(out_dir).as_posix()] = _digest_bytes(p.read_bytes())
    return {
        "exit_code": exit_code & 0xFFFFFFFF,
        "stdout": _digest_bytes(stdout_bytes),
        "stderr": _digest_bytes(stderr_bytes),
        "output": files,
    }


def _compare_observations(
    native_obs: list[dict[str, Any]],
    wani_obs: list[dict[str, Any]],
    plain_obs: list[dict[str, Any]],
) -> dict[str, Any]:
    def is_stable(vals: list[Any]) -> bool:
        return all(v == vals[0] for v in vals)

    effects: dict[str, Any] = {}
    for key in ("exit_code", "stdout", "stderr", "output"):
        n_vals = [o[key] for o in native_obs]
        w_vals = [o[key] for o in wani_obs]
        p_vals = [o[key] for o in plain_obs]
        if not (is_stable(n_vals) and is_stable(w_vals) and is_stable(p_vals)):
            verdict = "unstable"
        elif w_vals[0] != p_vals[0]:
            verdict = "instrumentation_difference"
        else:
            verdict = "match" if n_vals[0] == w_vals[0] else "difference"
        effects[key] = {
            "verdict": verdict,
            "native": n_vals[0],
            "wani": w_vals[0],
            "wani_plain": p_vals[0],
        }
    return effects


def _run_dtrace_script(
    *,
    executable: Path,
    arguments: list[str],
    workdir: Path,
    stdin_path: str,
    environment: dict[str, str],
    dtrace_script: Path,
    trace_path: Path,
    log_path: Path,
    result_path: Path,
    timeout: int,
    buffer_mib: int,
) -> dict[str, Any]:
    req_path = trace_path.parent / (trace_path.stem + "-request.json")
    req = {
        "executable": str(executable),
        "arguments": arguments,
        "working_directory": str(workdir),
        "stdin": stdin_path,
        "stdout_path": str(workdir / "stdout.bin"),
        "stderr_path": str(workdir / "stderr.bin"),
        "environment": environment,
        "dtrace_script": str(dtrace_script),
        "trace_path": str(trace_path),
        "dtrace_log": str(log_path),
        "result_path": str(result_path),
        "timeout": timeout,
        "buffer_mib": buffer_mib,
    }
    req_path.write_text(json.dumps(req, indent=2) + "\n", encoding="utf-8")
    subprocess.run(
        ["pwsh.exe", "-NoProfile", "-File", str(TOOL / "capture-pe-native.ps1"), str(req_path)],
        cwd=workdir,
        check=True,
    )
    return json.loads(result_path.read_text(encoding="utf-8"))


def _list_native_syscall_probes(cwd: Path) -> tuple[set[str], dict[str, set[int]]]:
    out = subprocess.check_output(
        ["dtrace.exe", "-ln", "syscall::Nt*:return"],
        cwd=cwd,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    probes = set(re.findall(r"\b(Nt[A-Za-z0-9_]+)\s+return\s*$", out, re.MULTILINE))
    lv_out = subprocess.check_output(
        ["dtrace.exe", "-lv", "-n", "syscall::Nt*:entry"],
        cwd=cwd,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    unknown_args = dtrace_gen.parse_dtrace_unknown_args(lv_out)
    return probes, unknown_args


def capture_native_two_pass(
    *,
    executable: Path,
    arguments: list[str],
    run_dir: Path,
    input_fixture: Path | None,
    stdin_path: str,
    environment: dict[str, str],
    registry: dict,
    available_probes: set[str],
    unknown_args_by_api: dict[str, set[int]] | None = None,
    timeout: int = 30,
    max_per_shard: int = 24,
    initial_buffer_mib: int = 16,
    repro_marker_scope: bool = False,
) -> tuple[trace_ir.CanonicalTrace, dict[str, Any], dict[str, Any]]:
    """Run Pass 1 discovery + Pass 2 sharded deep I/O DTrace capture with drop retry."""
    run_dir.mkdir(parents=True, exist_ok=True)
    # Pass 1: Discovery
    p1_dir = run_dir / "pass1-discovery"
    _prepare_workdir(p1_dir, input_fixture)
    p1_script = p1_dir / "discovery.d"
    p1_script.write_text(dtrace_gen.generate_discovery_script(), encoding="ascii", newline="\n")
    p1_trace = p1_dir / "discovery.txt"
    p1_log = p1_dir / "dtrace.log"
    p1_res_path = p1_dir / "result.json"
    p1_res = _run_dtrace_script(
        executable=executable,
        arguments=arguments,
        workdir=p1_dir,
        stdin_path=stdin_path,
        environment=environment,
        dtrace_script=p1_script,
        trace_path=p1_trace,
        log_path=p1_log,
        result_path=p1_res_path,
        timeout=timeout,
        buffer_mib=8,
    )
    if p1_res.get("timed_out"):
        raise RuntimeError("Native workload timed out during Pass 1 discovery")
    obs = _observe_run(p1_dir, int(p1_res.get("exit_code") or 0))
    discovered = dtrace_gen.parse_discovery_output(p1_trace.read_text(encoding="ascii", errors="replace"))
    (p1_dir / "discovered.json").write_text(json.dumps(discovered, indent=2) + "\n", encoding="utf-8")

    # Pass 2: Sharded deep I/O capture
    shards = dtrace_gen.plan_shards(
        registry,
        sorted(discovered.keys()),
        available_probes,
        max_apis_per_shard=max_per_shard,
    )
    # Capture handle dependencies in the same process as each shard's targets.
    dependency_apis = [
        api for shard in shards for api in shard
        if any(api.get(role, -1) >= 0 for role in (
            "creates_handle_arg", "mutates_handle_arg", "closes_handle_arg",
        ))
    ]
    shard_texts: list[str] = []
    shard_work_dirs: list[str] = []
    total_drops = 0
    total_faults = 0
    shard_meta: list[dict[str, Any]] = []

    for shard_idx, apis in enumerate(shards, start=1):
        s_dir = run_dir / f"pass2-shard-{shard_idx}"
        s_script = s_dir / f"capture-shard-{shard_idx}.d"
        s_dir.mkdir(parents=True, exist_ok=True)
        s_script.write_text(
            dtrace_gen.generate_shard_script(
                apis,
                max_capture=registry["max_capture_bytes"],
                unknown_args_by_api=unknown_args_by_api,
                repro_marker_scope=repro_marker_scope,
                dependency_apis=dependency_apis,
            ),
            encoding="ascii",
            newline="\n",
        )
        buf_mib = initial_buffer_mib
        diag: dict[str, Any] = {}
        s_trace = s_dir / "trace.txt"
        while True:
            _prepare_workdir(s_dir, input_fixture)
            s_log = s_dir / "dtrace.log"
            s_res_path = s_dir / "result.json"
            s_res = _run_dtrace_script(
                executable=executable,
                arguments=arguments,
                workdir=s_dir,
                stdin_path=stdin_path,
                environment=environment,
                dtrace_script=s_script,
                trace_path=s_trace,
                log_path=s_log,
                result_path=s_res_path,
                timeout=timeout,
                buffer_mib=buf_mib,
            )
            if s_res.get("timed_out"):
                raise RuntimeError(f"Native workload timed out during Pass 2 shard {shard_idx}")
            diag = dtrace_gen.classify_dtrace_stderr(s_log.read_text(encoding="utf-8", errors="replace"))
            if diag["has_drops"] and buf_mib < 64:
                buf_mib = min(64, buf_mib * 2)
                continue
            if diag["has_fatal"] and not diag["has_drops"]:
                raise RuntimeError(f"DTrace fatal error in shard {shard_idx}: {diag['fatal_lines']}")
            break
        total_drops += diag.get("drops", 0)
        total_faults += diag.get("invalid_address_faults", 0)
        shard_texts.append(s_trace.read_text(encoding="ascii", errors="replace"))
        shard_work_dirs.append(str(s_dir))
        shard_meta.append({
            "shard": shard_idx,
            "apis": [a["name"] for a in apis],
            "dependency_apis": [a["name"] for a in dependency_apis if a not in apis],
            "buffer_mib": buf_mib,
            "drops": diag.get("drops", 0),
            "invalid_address_faults": diag.get("invalid_address_faults", 0),
        })

    trace = trace_ir.parse_dtrace_capture(shard_texts, registry, shard_work_dirs=shard_work_dirs)
    if total_drops > 0:
        trace.incomplete = True
    trace.diagnostics.update(
        pass1_discovered_apis=len(discovered),
        pass2_shards=shard_meta,
        dtrace_drops=total_drops,
        dtrace_invalid_address_faults=total_faults,
    )
    (run_dir / "native-calls.json").write_text(json.dumps(trace.to_dict(), indent=2) + "\n", encoding="utf-8")
    return trace, obs, trace.diagnostics


def capture_wani_pe(
    *,
    wani_exe: Path,
    executable: Path,
    arguments: list[str],
    run_dir: Path,
    input_fixture: Path | None,
    stdin_file: Path | None,
    environment: dict[str, str],
    registry: dict,
    timeout: int,
    with_trace: bool,
) -> tuple[trace_ir.CanonicalTrace | None, dict[str, Any]]:
    """Run unmodified x64 PE under `wani run-pe` (with or without `--ntapi-trace`)."""
    _prepare_workdir(run_dir, input_fixture)
    # Copy executable into run_dir so relative guest mounts work identically to native.
    local_exe = run_dir / executable.name
    shutil.copy2(executable, local_exe)

    trace_path = run_dir / "wani-ntapi-trace.jsonl"
    argv = [
        str(wani_exe),
        "run-pe",
        str(local_exe),
        "--mount-ro",
        "C:/",
        str(run_dir),
        "--mount",
        "C:/output",
        str(run_dir / "output"),
        "--cwd",
        "C:/",
        "--timeout-ms",
        str(timeout * 1000),
    ]
    if with_trace:
        argv += ["--ntapi-trace", str(trace_path)]
    if stdin_file is None:
        argv += ["--no-stdin"]
    for k, v in environment.items():
        argv += ["--env", f"{k}={v}"]
    if arguments:
        argv += ["--", *arguments]

    stdin_src = stdin_file if stdin_file else Path("NUL")
    with (
        stdin_src.open("rb") as fin,
        (run_dir / "stdout.bin").open("wb") as fout,
        (run_dir / "stderr.bin").open("wb") as ferr,
    ):
        proc = subprocess.run(
            argv,
            cwd=run_dir,
            stdin=fin,
            stdout=fout,
            stderr=ferr,
            timeout=timeout + 15,
            check=False,
        )
    obs = _observe_run(run_dir, proc.returncode)
    if not with_trace:
        return None, obs

    raw_jsonl = trace_path.read_text(encoding="utf-8", errors="replace") if trace_path.is_file() else ""
    trace = trace_ir.parse_wani_trace(raw_jsonl, registry)
    (run_dir / "wani-calls.json").write_text(json.dumps(trace.to_dict(), indent=2) + "\n", encoding="utf-8")
    return trace, obs


def _slice_trace_to_repro_markers(trace: trace_ir.CanonicalTrace) -> trace_ir.CanonicalTrace:
    """Restrict a repro.exe trace strictly to calls between marker NtClose(-10157..-10158)."""
    if trace.side == "native" and any("source_shard" in event for event in trace.scope_events):
        inner = [
            call for call in trace.calls if call.phase == "main" and not (
                call.api == "NtClose" and call.inputs and
                call.inputs[0].raw & 0xFFFFFFFF in {0xFFFFD853, 0xFFFFD852}
            )
        ]
        for idx, call in enumerate(inner):
            call.call_index = idx
        return trace_ir.CanonicalTrace(
            side=trace.side,
            calls=inner,
            handles=trace.handles,
            scope_events=trace.scope_events,
            main_tid=trace.main_tid,
            incomplete=trace.incomplete,
            diagnostics=trace.diagnostics,
        )
    begin_idx = None
    end_idx = None
    for i, c in enumerate(trace.calls):
        if c.api == "NtClose" and c.inputs:
            raw = c.inputs[0].raw & 0xFFFFFFFF
            if raw == 0xFFFFD853 and begin_idx is None:
                begin_idx = i
            elif raw == 0xFFFFD852 and begin_idx is not None:
                end_idx = i
                break
    if begin_idx is not None and end_idx is not None and end_idx > begin_idx:
        inner = trace.calls[begin_idx + 1:end_idx]
        for idx, c in enumerate(inner):
            c.call_index = idx
            c.phase = "main"
        return trace_ir.CanonicalTrace(
            side=trace.side,
            calls=inner,
            handles=trace.handles,
            scope_events=[{"kind": "scope", "phase": "begin", "tid": trace.main_tid or 0}],
            main_tid=trace.main_tid,
            incomplete=trace.incomplete,
            diagnostics=trace.diagnostics,
        )
    return trace


def _same_finding(expected: dict[str, Any], actual: dict[str, Any]) -> bool:
    if any(expected.get(key) != actual.get(key) for key in (
        "api", "category", "info_class", "native_status", "wani_status",
    )):
        return False
    expected_diffs = expected.get("diffs", [])
    actual_diffs = actual.get("diffs", [])
    return bool(expected_diffs) and all(
        any(all(original.get(key) == candidate.get(key) for key in (
            "location", "semantic", "native_value", "wani_value",
        )) for candidate in actual_diffs)
        for original in expected_diffs
    )


def _make_live_repro_oracle(
    *,
    wani_exe: Path,
    registry: dict,
    available_probes: set[str],
    unknown_args_by_api: dict[str, set[int]] | None,
    timeout: int,
    verify_repeats: int = 2,
):
    """Build a live Windows compile + marker-isolated dual-run verification oracle for Option 5A."""
    def oracle(repro_dir: Path, finding: dict[str, Any]) -> repro_mod.OracleResult:
        c_path = repro_dir / "repro.c"
        exe_path = repro_dir / "repro.exe"
        comp = subprocess.run(
            [
                "cl.exe",
                "/nologo",
                "/O2",
                "/utf-8",
                "/DWIN32_LEAN_AND_MEAN",
                str(c_path),
                f"/Fe:{exe_path}",
                "/link",
                "kernel32.lib",
                "ntdll.lib",
            ],
            cwd=repro_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if comp.returncode != 0 or not exe_path.is_file():
            return repro_mod.OracleResult(
                compiled=False,
                reproduced=False,
                error=f"cl.exe failed with exit code {comp.returncode}",
                compile_log=(comp.stdout + "\n" + comp.stderr).strip(),
            )

        in_dir = repro_dir / "input" if (repro_dir / "input").is_dir() else None
        matched = 0
        run_logs: list[str] = []
        target_api = finding["api"]
        marker_prefix = f"REPRO_TARGET api={target_api} ".encode("ascii")

        for rep in range(1, verify_repeats + 1):
            try:
                vdir = repro_dir / f"_verify_{rep}"
                n_trace, n_obs, _ = capture_native_two_pass(
                    executable=exe_path,
                    arguments=[],
                    run_dir=vdir / "native",
                    input_fixture=in_dir,
                    stdin_path="NUL",
                    environment={},
                    registry=registry,
                    available_probes=available_probes,
                    unknown_args_by_api=unknown_args_by_api,
                    timeout=min(timeout, 20),
                    max_per_shard=24,
                    initial_buffer_mib=8,
                    repro_marker_scope=True,
                )
                w_trace, w_obs = capture_wani_pe(
                    wani_exe=wani_exe,
                    executable=exe_path,
                    arguments=[],
                    run_dir=vdir / "wani",
                    input_fixture=in_dir,
                    stdin_file=None,
                    environment={},
                    registry=registry,
                    timeout=min(timeout, 20),
                    with_trace=True,
                )
                assert w_trace is not None

                # Confirm repro.exe actually executed its TARGET call cleanly on both sides.
                n_stdout = (vdir / "native" / "pass1-discovery" / "stdout.bin").read_bytes()
                w_stdout = (vdir / "wani" / "stdout.bin").read_bytes()
                if n_obs["exit_code"] != 0 or w_obs["exit_code"] != 0 or marker_prefix not in n_stdout or marker_prefix not in w_stdout:
                    run_logs.append(
                        f"repeat {rep}: repro.exe did not execute TARGET cleanly "
                        f"(native_exit={n_obs['exit_code']}, wani_exit={w_obs['exit_code']})"
                    )
                    continue

                # Isolate strictly to calls inside repro.c's marker window (zero loader/CRT noise).
                n_scoped = _slice_trace_to_repro_markers(n_trace)
                w_scoped = _slice_trace_to_repro_markers(w_trace)
                res = differ.compare_traces(
                    [n_scoped],
                    [w_scoped],
                    registry,
                    work_dir=str(vdir / "native" / "pass1-discovery"),
                    phases={"main"},
                )
                hit = not res["trace_incomplete"] and any(
                    _same_finding(finding, candidate) for candidate in res["findings"]
                )
                if hit:
                    matched += 1
                run_logs.append(f"repeat {rep}: outcome={res['outcome']} scoped_calls=({len(n_scoped.calls)},{len(w_scoped.calls)}) hit={hit}")
            except Exception as exc:  # noqa: BLE001
                run_logs.append(f"repeat {rep}: error={exc}")

        return repro_mod.OracleResult(
            compiled=True,
            reproduced=(matched == verify_repeats),
            matched_repeats=matched,
            total_repeats=verify_repeats,
            run_log="\n".join(run_logs),
        )

    return oracle


def cmd_run(args: argparse.Namespace) -> int:
    if sys.platform != "win32":
        print("Live `run` mode requires Windows x64 (use `analyze` for offline trace diffing).", file=sys.stderr)
        return 3

    out_dir: Path = args.output.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    registry = dtrace_gen.load_registry(args.registry)
    executable = args.executable.resolve(strict=True)
    wani_exe = (args.build / "wani.exe").resolve(strict=True)
    input_fixture = args.input.resolve(strict=True) if args.input else None
    stdin_file = args.stdin.resolve(strict=True) if args.stdin else None
    env_map = {}
    for entry in args.env or []:
        if "=" not in entry:
            raise ValueError(f"Expected --env NAME=VALUE, got {entry!r}")
        k, v = entry.split("=", 1)
        env_map[k] = v

    metadata = {
        "mode": "dual-run-pe",
        "backend": "wani-run-pe",
        "executable": str(executable),
        "arguments": args.arguments,
        "repetitions": args.repeats,
        "registry_summary": registry["summary"],
    }
    diff_result: dict[str, Any] | None = None
    repro_results: list[dict[str, Any]] = []
    capture_diag: dict[str, Any] = {}
    fatal_error: str | None = None

    try:
        available_probes, unknown_args_by_api = _list_native_syscall_probes(out_dir)
        (out_dir / "native-probes.txt").write_text("\n".join(sorted(available_probes)) + "\n", encoding="ascii")

        native_traces: list[trace_ir.CanonicalTrace] = []
        wani_traces: list[trace_ir.CanonicalTrace] = []
        native_obs: list[dict[str, Any]] = []
        wani_obs: list[dict[str, Any]] = []
        plain_obs: list[dict[str, Any]] = []
        native_diags: list[dict[str, Any]] = []

        for rep in range(1, args.repeats + 1):
            nt, no, nd = capture_native_two_pass(
                executable=executable,
                arguments=args.arguments,
                run_dir=out_dir / f"native-{rep}",
                input_fixture=input_fixture,
                stdin_path=str(stdin_file) if stdin_file else "NUL",
                environment=env_map,
                registry=registry,
                available_probes=available_probes,
                unknown_args_by_api=unknown_args_by_api,
                timeout=args.timeout,
                max_per_shard=args.max_per_shard,
            )
            native_traces.append(nt)
            native_obs.append(no)
            native_diags.append(nd)

            wt, wo = capture_wani_pe(
                wani_exe=wani_exe,
                executable=executable,
                arguments=args.arguments,
                run_dir=out_dir / f"wani-{rep}",
                input_fixture=input_fixture,
                stdin_file=stdin_file,
                environment=env_map,
                registry=registry,
                timeout=args.timeout,
                with_trace=True,
            )
            assert wt is not None
            wani_traces.append(wt)
            wani_obs.append(wo)

            _, po = capture_wani_pe(
                wani_exe=wani_exe,
                executable=executable,
                arguments=args.arguments,
                run_dir=out_dir / f"wani-plain-{rep}",
                input_fixture=input_fixture,
                stdin_file=stdin_file,
                environment=env_map,
                registry=registry,
                timeout=args.timeout,
                with_trace=False,
            )
            plain_obs.append(po)

        capture_diag = {
            "native_available_syscall_probes": len(available_probes),
            "native_runs": native_diags,
            "wani_runs": [t.diagnostics for t in wani_traces],
        }
        observations = _compare_observations(native_obs, wani_obs, plain_obs)
        diff_result = differ.compare_traces(
            native_traces,
            wani_traces,
            registry,
            work_dir=str(out_dir / "native-1" / "pass1-discovery"),
            ignore_apis=set(args.ignore_ntapi or []),
            observations=observations,
        )

        # Option 5A: Automatic minimal reproducer generation for high-severity findings
        oracle = None if args.no_repro_verify else _make_live_repro_oracle(
            wani_exe=wani_exe,
            registry=registry,
            available_probes=available_probes,
            unknown_args_by_api=unknown_args_by_api,
            timeout=args.timeout,
        )
        target_findings = [f for f in diff_result["findings"] if f["severity"] == "high"][: args.max_repro]
        for finding in target_findings:
            rres = repro_mod.generate_repro_for_finding(
                finding,
                native_traces[0],
                registry,
                out_dir / "reproducers",
                work_dir=str(out_dir / "native-1" / "pass1-discovery"),
                fixture_source_root=out_dir / "native-1" / "pass1-discovery",
                oracle=oracle,
                max_ddmin_iterations=args.ddmin_iterations,
                timeout_seconds=args.repro_timeout,
            )
            repro_results.append(rres.to_dict())
    except Exception as exc:  # noqa: BLE001 — guaranteed report emission
        fatal_error = f"{type(exc).__name__}: {exc}"
    finally:
        payload = report_mod.build_report_payload(
            metadata=metadata,
            diff_result=diff_result,
            repro_results=repro_results,
            capture_diagnostics=capture_diag,
            error=fatal_error,
        )
        json_path, md_path = report_mod.write_reports(out_dir, payload)
        print(f"NTAPI PE diff outcome={payload['outcome']} -> {json_path} / {md_path}")

    if fatal_error and not diff_result:
        return 3
    return {"match": 0, "difference": 1, "path_difference": 2, "inconclusive": 2, "error": 3}[payload["outcome"]]


def cmd_analyze(args: argparse.Namespace) -> int:
    """Offline analysis mode: parse traces, diff, synthesize reproducers, always write reports."""
    out_dir: Path = args.output.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    registry = dtrace_gen.load_registry(args.registry)
    metadata = {
        "mode": "offline-analyze",
        "backend": "wani-run-pe",
        "native_traces": [str(p) for p in args.native_trace],
        "wani_traces": [str(p) for p in args.wani_trace],
        "repetitions": 1,
        "registry_summary": registry["summary"],
    }
    diff_result: dict[str, Any] | None = None
    repro_results: list[dict[str, Any]] = []
    capture_diag: dict[str, Any] = {}
    fatal_error: str | None = None

    try:
        shard_texts = [p.read_text(encoding="utf-8", errors="replace") for p in args.native_trace]
        native_trace = trace_ir.parse_dtrace_capture(shard_texts, registry)
        wani_traces = [
            trace_ir.parse_wani_trace(p.read_text(encoding="utf-8", errors="replace"), registry)
            for p in args.wani_trace
        ]
        capture_diag = {
            "native": native_trace.diagnostics,
            "wani": [t.diagnostics for t in wani_traces],
        }
        diff_result = differ.compare_traces(
            [native_trace],
            wani_traces,
            registry,
            work_dir=args.work_dir,
            ignore_apis=set(args.ignore_ntapi or []),
        )
        target_findings = [f for f in diff_result["findings"] if f["severity"] == "high"][: args.max_repro]
        for finding in target_findings:
            rres = repro_mod.generate_repro_for_finding(
                finding,
                native_trace,
                registry,
                out_dir / "reproducers",
                work_dir=args.work_dir,
                oracle=None,
            )
            repro_results.append(rres.to_dict())
    except Exception as exc:  # noqa: BLE001 — guaranteed report emission
        fatal_error = f"{type(exc).__name__}: {exc}"
    finally:
        payload = report_mod.build_report_payload(
            metadata=metadata,
            diff_result=diff_result,
            repro_results=repro_results,
            capture_diagnostics=capture_diag,
            error=fatal_error,
        )
        json_path, md_path = report_mod.write_reports(out_dir, payload)
        print(f"NTAPI PE analyze outcome={payload['outcome']} -> {json_path} / {md_path}")

    if fatal_error and not diff_result:
        return 3
    return {"match": 0, "difference": 1, "path_difference": 2, "inconclusive": 2, "error": 3}[payload["outcome"]]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=dtrace_gen.DEFAULT_REGISTRY)
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Live Windows dual-run differential test")
    p_run.add_argument("--build", type=Path, required=True)
    p_run.add_argument("--executable", type=Path, required=True)
    p_run.add_argument("--output", type=Path, required=True)
    p_run.add_argument("--input", type=Path, default=None)
    p_run.add_argument("--stdin", type=Path, default=None)
    p_run.add_argument("--env", action="append", default=[])
    p_run.add_argument("--ignore-ntapi", action="append", default=[])
    p_run.add_argument("--repeats", type=int, default=2)
    p_run.add_argument("--timeout", type=int, default=30)
    p_run.add_argument("--max-per-shard", type=int, default=24)
    p_run.add_argument("--max-repro", type=int, default=10)
    p_run.add_argument("--repro-timeout", type=float, default=120.0)
    p_run.add_argument("--ddmin-iterations", type=int, default=16)
    p_run.add_argument("--no-repro-verify", action="store_true")
    p_run.add_argument("arguments", nargs="*")

    p_an = sub.add_parser("analyze", help="Offline trace diff, repro synthesis, and report generation")
    p_an.add_argument("--native-trace", type=Path, action="append", required=True)
    p_an.add_argument("--wani-trace", type=Path, action="append", required=True)
    p_an.add_argument("--output", type=Path, required=True)
    p_an.add_argument("--work-dir", default=None)
    p_an.add_argument("--ignore-ntapi", action="append", default=[])
    p_an.add_argument("--max-repro", type=int, default=10)

    args = parser.parse_args()
    if args.command == "run":
        return cmd_run(args)
    return cmd_analyze(args)


if __name__ == "__main__":
    sys.exit(main())
