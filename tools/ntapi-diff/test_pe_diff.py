#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive unit and integration tests for non-invasive NTAPI I/O differential testing."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOL = Path(__file__).resolve().parent
ROOT = TOOL.parent.parent
if str(TOOL) not in sys.path:
    sys.path.insert(0, str(TOOL))

import differ
import diff_pe
import dtrace_gen
import registry as registry_mod
import report as report_mod
import repro as repro_mod
import trace_ir


def _format_tracemem(data: bytes) -> str:
    if not data:
        return ""
    lines = ["             0  1  2  3  4  5  6  7  8  9  a  b  c  d  e  f  0123456789abcdef"]
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hex_cols = " ".join(f"{b:02x}" for b in chunk)
        ascii_cols = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"         {off:x}: {hex_cols:<47s}  {ascii_cols}")
    return "\n".join(lines) + "\n"


def _make_file_standard_info(alloc: int, eof: int, links: int, del_pend: int, is_dir: int) -> bytes:
    return struct.pack("<qqIBBxx", alloc, eof, links, del_pend, is_dir)


def _make_process_basic_info(exit_status: int, peb: int, affinity: int, base_prio: int, pid: int, ppid: int) -> bytes:
    return struct.pack("<I4xQQi4xQQ", exit_status, peb, affinity, base_prio, pid, ppid)


class TraceEncodingTests(unittest.TestCase):
    def test_cpp_json_escaping_preserves_utf8_and_control_characters(self):
        compiler = shutil.which("clang++") or shutil.which("g++")
        if not compiler:
            self.skipTest("A C++ compiler is required to check the trace JSON encoder")
        source = (ROOT / "src/host/windows/ntapi_trace.cpp").read_text(encoding="utf-8")
        start = source.index("void append_json_escaped(")
        end = source.index("void append_utf16_as_json(", start)
        program = (
            "#include <cstdio>\n#include <iostream>\n#include <iterator>\n#include <string>\n"
            + source[start:end]
            + "int main() {\n"
            "    std::string input(std::istreambuf_iterator<char>(std::cin), {});\n"
            "    std::string output;\n"
            "    append_json_escaped(output, input.data(), input.size());\n"
            "    std::cout << output;\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cpp_path = root / "trace-json.cpp"
            exe_path = root / "trace-json.exe"
            cpp_path.write_text(program, encoding="utf-8")
            subprocess.run([compiler, "-std=c++17", str(cpp_path), "-o", str(exe_path)], check=True, capture_output=True)
            for payload in ('C:\\中文\\résumé-😀.txt', 'quote" slash\\\n\t\r\b\f\x00\x1f'):
                with self.subTest(payload=payload):
                    completed = subprocess.run([str(exe_path)], input=payload.encode("utf-8"), capture_output=True, check=True)
                    self.assertEqual(json.loads(completed.stdout), payload)


class RegistryTests(unittest.TestCase):
    def test_registry_does_not_depend_on_clang_executable_name(self):
        registries = []
        with tempfile.TemporaryDirectory() as directory:
            include = Path(directory)
            (include / "winternl.h").touch()
            for compiler in ("/usr/bin/clang-20", r"C:\Tools\clang.EXE"):
                with (
                    patch.object(registry_mod, "find_clang", return_value=compiler),
                    patch.object(registry_mod, "extract_clang_ast", return_value={}) as extract,
                ):
                    registries.append(registry_mod.build_registry(
                        ROOT, TOOL / "ntapi-policy.json", wine_include=include,
                    ))
                    extract.assert_called_once_with(ROOT, compiler, include)
        self.assertEqual(registries[0]["ast_source"], "clang_ast")
        self.assertEqual(registries[0], registries[1])

    def test_registry_is_complete_and_in_sync(self):
        reg = dtrace_gen.load_registry()
        self.assertGreaterEqual(reg["summary"]["total_registered"], 168)
        self.assertGreaterEqual(reg["summary"]["tier_2"], 20)
        self.assertGreaterEqual(reg["summary"]["clang_ast_matched"], 160)
        # Verify CLI completeness & sync gate
        proc = subprocess.run(
            [sys.executable, str(TOOL / "registry.py"), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

    def test_max_arity_and_required_apis_present(self):
        reg = dtrace_gen.load_registry()
        by_name = {a["name"]: a for a in reg["apis"]}
        self.assertIn("NtCreateNamedPipeFile", by_name)
        self.assertEqual(by_name["NtCreateNamedPipeFile"]["arity"], 14)
        self.assertTrue(by_name["NtContinue"]["skip_trampoline"])
        self.assertTrue(by_name["NtCurrentTeb"]["user_mode_only"])
        self.assertEqual(by_name["NtQueryInformationFile"]["tier"], 2)


class CaptureWorkdirTests(unittest.TestCase):
    def test_retry_restores_fixture_and_output_without_removing_capture_files(self):
        registry = dtrace_gen.load_registry()
        buffers = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "fixture"
            fixture.mkdir()
            (fixture / "payload.bin").write_bytes(b"original")

            def capture(**kwargs):
                work = kwargs["workdir"]
                self.assertEqual((work / "input/payload.bin").read_bytes(), b"original")
                self.assertEqual(list((work / "output").iterdir()), [])
                self.assertTrue(kwargs["dtrace_script"].is_file())
                if kwargs["dtrace_script"].name == "discovery.d":
                    kwargs["trace_path"].write_text("HIT NtClose 1\nRET NtClose c0000008 1\n")
                    kwargs["log_path"].write_text("")
                else:
                    buffers.append(kwargs["buffer_mib"])
                    # CREATE_NEW must succeed again after the dropped attempt.
                    with (work / "output/once.bin").open("xb") as output:
                        output.write(b"result")
                    (work / "input/payload.bin").write_bytes(b"changed")
                    (work / "input/extra.bin").touch()
                    kwargs["trace_path"].write_text(
                        "E 1:1 100 1 1 NtClose ffffffffffffcfc7\n"
                        "R 1:1 110 1 1 NtClose c0000008 0\n"
                    )
                    kwargs["log_path"].write_text("dtrace: 1 drops on CPU 0\n" if len(buffers) == 1 else "")
                return {"exit_code": 0, "timed_out": False}

            with patch.object(diff_pe, "_run_dtrace_script", side_effect=capture):
                trace, _, diagnostics = diff_pe.capture_native_two_pass(
                    executable=root / "program.exe", arguments=[], run_dir=root / "run",
                    input_fixture=fixture, stdin_path="NUL", environment={}, registry=registry,
                    available_probes={"NtClose"}, initial_buffer_mib=8,
                )
            self.assertEqual(buffers, [8, 16])
            self.assertFalse(trace.incomplete)
            self.assertEqual(len(trace.calls), 1)
            self.assertEqual(diagnostics["dtrace_drops"], 0)
            self.assertEqual((fixture / "payload.bin").read_bytes(), b"original")

    def test_preparation_without_fixture_clears_previous_workload_files(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            diff_pe._prepare_workdir(work, None)
            (work / "input/created.bin").touch()
            (work / "output/created.bin").touch()
            script = work / "capture.d"
            script.write_text("capture script")
            diff_pe._prepare_workdir(work, None)
            self.assertEqual(list((work / "input").iterdir()), [])
            self.assertEqual(list((work / "output").iterdir()), [])
            self.assertEqual(script.read_text(), "capture script")

    def test_overlapping_fixture_is_rejected_before_removing_files(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory) / "run"
            diff_pe._prepare_workdir(work, None)
            payload = work / "input/payload.bin"
            payload.write_bytes(b"keep")
            for fixture in (work / "input", work / "output", work, payload.parent / "nested"):
                fixture.mkdir(exist_ok=True)
                with self.subTest(fixture=fixture), self.assertRaises(ValueError):
                    diff_pe._prepare_workdir(work, fixture)
                self.assertEqual(payload.read_bytes(), b"keep")


class DTraceGeneratorTests(unittest.TestCase):
    def test_nested_calls_keep_sequence_ids_by_depth(self):
        reg = dtrace_gen.load_registry()
        apis = [api for api in reg["apis"] if api["name"] in {"NtQueryInformationFile", "NtClose"}]
        script = dtrace_gen.generate_shard_script(apis)
        self.assertIn("self->call_seq[self->depth] = self->tseq;", script)
        self.assertIn("self->call_seq[self->depth] = 0;", script)
        self.assertNotIn("(uint64_t)self->tseq,", script)
        raw = (
            "E 10:1 100 10 1 NtQueryInformationFile 100 7200 7400 18 5\n"
            "E 10:2 110 10 2 NtClose 100\n"
            "R 10:2 120 10 2 NtClose c0000008 0\n"
            "R 10:1 130 10 1 NtQueryInformationFile 00000000 0\n"
            "PO 10:1 1 iosb 00000000 24\n"
        )
        trace = trace_ir.parse_dtrace_capture([raw], reg)
        self.assertFalse(trace.incomplete)
        self.assertEqual([(call.api, call.status) for call in trace.calls], [
            ("NtQueryInformationFile", "00000000"), ("NtClose", "c0000008"),
        ])
        self.assertEqual(trace.calls[0].outputs[0].value, {"status": "00000000", "information": 24})
        corrupt = trace_ir.parse_dtrace_capture([raw.replace("R 10:1", "R 10:2")], reg)
        self.assertTrue(corrupt.incomplete)
        self.assertEqual(corrupt.calls, [])

    def test_discovery_script_and_parser(self):
        script = dtrace_gen.generate_discovery_script()
        self.assertIn("syscall::Nt*:entry", script)
        self.assertIn("syscall::NtSetEvent:entry", script)
        sample = """READY
HIT NtCreateFile 4
HIT NtQueryInformationFile 2
RET NtCreateFile 00000000 3
RET NtCreateFile c0000034 1
RET NtQueryInformationFile 00000000 2
"""
        parsed = dtrace_gen.parse_discovery_output(sample)
        self.assertEqual(parsed["NtCreateFile"]["hits"], 4)
        self.assertEqual(parsed["NtCreateFile"]["statuses"], {"00000000": 3, "c0000034": 1})
        self.assertEqual(parsed["NtQueryInformationFile"]["hits"], 2)

    def test_two_pass_sharding_and_safe_tracemem(self):
        reg = dtrace_gen.load_registry()
        all_names = [a["name"] for a in reg["apis"]]
        shards = dtrace_gen.plan_shards(reg, all_names, max_apis_per_shard=20)
        self.assertGreater(len(shards), 1)
        flattened = {a["name"] for s in shards for a in s}
        self.assertNotIn("NtContinue", flattened)
        self.assertNotIn("NtCurrentTeb", flattened)
        self.assertIn("NtCreateFile", flattened)
        self.assertIn("NtQueryInformationFile", flattened)
        script = dtrace_gen.generate_shard_script(shards[0])
        self.assertIn("alloca(1)", script)
        self.assertIn("0x0000800000000000ULL", script)
        self.assertNotIn("self->kmode", script)
        self.assertNotIn("g_seq", script)  # Uses race-free thread-local tid:tseq
        self.assertNotIn("bufpolicy=ring", script)

    def test_high_address_arguments_are_kept_and_inflight_exits_are_counted(self):
        reg = dtrace_gen.load_registry()
        raw = (
            "READY\n"
            # Raw handle values do not establish the caller's execution mode.
            "E 10:1 100 10 1 NtClose ffffffff80003334\n"
            "R 10:1 110 10 1 NtClose 00000000 0\n"
            # High addresses can also be invalid user input.
            "E 10:2 200 10 1 NtAllocateVirtualMemory ffffffffffffffff ffffe10e53dc7860 0 ffffe10e53dc7858 1000 4\n"
            "R 10:2 210 10 1 NtAllocateVirtualMemory 00000000 0\n"
            # Valid user-mode NtClose with invalid user handle -> must be kept
            "E 10:3 300 10 1 NtClose ffffffffffffcfcf\n"
            "R 10:3 310 10 1 NtClose c0000008 0\n"
            "E 10:4 320 10 1 NtQueryInformationProcess ffffffffffffffff 0 ffffffffffffffff 30 0\n"
            "R 10:4 330 10 1 NtQueryInformationProcess c0000005 0\n"
            # In-flight worker factory wait at process exit -> must not poison incomplete
            "E 11:1 400 11 1 NtWaitForWorkViaWorkerFactory 44 7000 1 7100 0\n"
        )
        tr = trace_ir.parse_dtrace_capture([raw], reg)
        self.assertFalse(tr.incomplete)
        self.assertEqual(tr.diagnostics["in_flight_at_exit"], 1)
        self.assertEqual(len(tr.calls), 4)
        self.assertEqual(tr.calls[2].status, "c0000008")
        self.assertEqual(tr.calls[3].api, "NtQueryInformationProcess")
        self.assertEqual(tr.calls[3].status, "c0000005")

    def test_stderr_classification_distinguishes_invalid_address_from_drops(self):
        benign = dtrace_gen.classify_dtrace_stderr(
            "dtrace: error on enabled probe ID 12: invalid address (0x0) in action #2\n"
        )
        self.assertFalse(benign["has_fatal"])
        self.assertEqual(benign["invalid_address_faults"], 1)

        dropped = dtrace_gen.classify_dtrace_stderr(
            "dtrace: 42 drops on CPU 3\n"
        )
        self.assertTrue(dropped["has_fatal"])
        self.assertTrue(dropped["has_drops"])


class TraceIRAndDifferTests(unittest.TestCase):
    def setUp(self):
        self.reg = dtrace_gen.load_registry()

    def test_confirmed_process_exit_does_not_make_trace_incomplete(self):
        native_txt, wani_txt = self._build_native_and_wani_file_scenario(wani_eof=12)
        native = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        events = [json.loads(line) for line in wani_txt.splitlines()]
        for code in (0, 37, 0xC0000005, -1):
            end = {**events[-1], "exit_code": code}
            entry = {
                "kind": "entry", "seq": 99, "pid": 99, "tid": 1,
                "api": "NtTerminateProcess", "phase": "main", "ts_enter": 4500,
                "in": [{"i": 0, "raw": "0xffffffffffffffff"}, {"i": 1, "raw": hex(code & 0xFFFFFFFF)}],
            }
            with self.subTest(code=code):
                text = "\n".join(json.dumps(e) for e in [*events[:-1], entry, end])
                wani = trace_ir.parse_wani_trace(text, self.reg)
                self.assertFalse(wani.incomplete)
                self.assertEqual(wani.diagnostics["in_flight_at_exit"], 1)
                self.assertEqual(wani.diagnostics["unpaired_entries"], 0)
                self.assertEqual(differ.compare_traces([native], [wani], self.reg, work_dir="C:\\work")["outcome"], "match")

    def test_unconfirmed_termination_stays_incomplete(self):
        _, wani_txt = self._build_native_and_wani_file_scenario()
        events = [json.loads(line) for line in wani_txt.splitlines()]
        entry = {
            "kind": "entry", "seq": 99, "pid": 99, "tid": 1,
            "api": "NtTerminateProcess", "phase": "main", "ts_enter": 4500,
            "in": [{"i": 0, "raw": "0xffffffffffffffff"}, {"i": 1, "raw": "0x0"}],
        }
        for change in (
            {"pid": 100}, {"tid": 2}, {"ts_enter": 6000}, {"phase": "init"},
            {"api": "NtQueryInformationProcess"}, {"in": []},
            {"in": [{"i": 1, "raw": "0x25"}]},
        ):
            with self.subTest(change=change):
                text = "\n".join(json.dumps(e) for e in [*events[:-1], {**entry, **change}, events[-1]])
                wani = trace_ir.parse_wani_trace(text, self.reg)
                self.assertTrue(wani.incomplete)
                self.assertEqual(wani.diagnostics["in_flight_at_exit"], 0)

        # A later call on this thread means that the termination did return.
        later = {**events[-2], "seq": 100, "ts_enter": 4600, "ts_leave": 4700}
        text = "\n".join(json.dumps(e) for e in [*events[:-1], entry, later, events[-1]])
        self.assertTrue(trace_ir.parse_wani_trace(text, self.reg).incomplete)

    def test_one_sided_api_is_a_path_difference(self):
        native_txt, wani_txt = self._build_native_and_wani_file_scenario()
        native = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        wani = trace_ir.parse_wani_trace(wani_txt, self.reg)
        for side in (native, wani):
            with self.subTest(side=side.side):
                changed = deepcopy(side)
                changed.calls = [c for c in changed.calls if c.api != "NtWriteFile"]
                result = differ.compare_traces(
                    [changed if side is native else native],
                    [changed if side is wani else wani], self.reg, work_dir="C:\\work",
                )
                self.assertEqual(result["outcome"], "path_difference")
                self.assertEqual(result["finding_counts"]["medium"], 1)

    def test_incomplete_wani_capture_cannot_match(self):
        native_txt, wani_txt = self._build_native_and_wani_file_scenario()
        native = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        events = [json.loads(line) for line in wani_txt.splitlines()]
        pending = {"kind": "entry", "seq": 99, "tid": 1, "api": "NtTerminateProcess"}
        cases = {
            "missing_end": events[:-1],
            "missing_begin": events[1:],
            "unpaired_entry": [*events[:-1], pending, events[-1]],
            "empty": [],
        }
        for name, records in cases.items():
            with self.subTest(name=name):
                wani = trace_ir.parse_wani_trace("\n".join(json.dumps(e) for e in records), self.reg)
                result = differ.compare_traces([native], [wani], self.reg, work_dir="C:\\work")
                self.assertTrue(wani.incomplete)
                self.assertEqual(result["outcome"], "inconclusive")

        # A failed terminating call can return and pair with its entry record.
        call = {**pending, "kind": "call", "status": "c0000008", "in": [], "out": []}
        paired = [*events[:-1], pending, call, events[-1]]
        self.assertFalse(trace_ir.parse_wani_trace("\n".join(json.dumps(e) for e in paired), self.reg).incomplete)

    def test_unstable_output_does_not_depend_on_repeat_order(self):
        native_txt, wani_txt = self._build_native_and_wani_file_scenario()
        _, changed_txt = self._build_native_and_wani_file_scenario(wani_eof=99)
        native = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        wani = trace_ir.parse_wani_trace(wani_txt, self.reg)
        changed = trace_ir.parse_wani_trace(changed_txt, self.reg)
        for runs in ([wani, changed], [changed, wani]):
            result = differ.compare_traces([native, native], runs, self.reg, work_dir="C:\\work")
            self.assertEqual(result["outcome"], "inconclusive")
            self.assertEqual([f["category"] for f in result["findings"]], ["unstable"])

    def test_shard_dependencies_preserve_local_lineage_without_duplicate_comparisons(self):
        native_txt, wani_txt = self._build_native_and_wani_file_scenario(wani_eof=99)
        query_start = native_txt.index("E 10:3")
        close_start = native_txt.index("E 10:4")
        # Shard 1 captures the file lifecycle. Shard 2 compares only the query
        # and captures its dependencies again in the same process.
        first = native_txt[:query_start] + native_txt[close_start:]
        second = "DEPENDENCY NtCreateFile\nDEPENDENCY NtWriteFile\nDEPENDENCY NtClose\n" + native_txt
        native = trace_ir.parse_dtrace_capture([first, second], self.reg)
        wani = trace_ir.parse_wani_trace(wani_txt, self.reg)
        query = next(c for c in native.calls if c.api == "NtQueryInformationFile")
        creator = next(c for c in native.calls if c.source_shard == 2 and c.api == "NtCreateFile")
        self.assertNotEqual(native.calls[0].created_handle, creator.created_handle)
        self.assertEqual(query.used_handles, [creator.created_handle])
        result = differ.compare_traces([native], [wani], self.reg, work_dir="C:\\work")
        self.assertEqual([f["category"] for f in result["findings"]], ["output_field_mismatch"])
        sliced = repro_mod.extract_causal_slice(result["findings"][0], native, work_dir="C:\\work")
        self.assertEqual(sliced.missing_handles, [])
        self.assertEqual([c.api for c in sliced.calls], ["NtCreateFile", "NtWriteFile", "NtQueryInformationFile"])
        self.assertTrue(all(c.source_shard == 2 for c in sliced.calls))

        # A creator observed only in a different process cannot supply a handle.
        unobserved = trace_ir.parse_dtrace_capture([native_txt[:query_start], native_txt[query_start:]], self.reg)
        self.assertTrue(unobserved.calls[2].used_handles[0].startswith("H#ext_"))

        by_name = {api["name"]: api for api in self.reg["apis"]}
        script = dtrace_gen.generate_shard_script(
            [by_name["NtQueryInformationFile"]],
            dependency_apis=[by_name[name] for name in ("NtCreateFile", "NtWriteFile", "NtClose")],
        )
        self.assertIn('printf("DEPENDENCY NtCreateFile\\n");', script)
        self.assertIn("syscall::NtWriteFile:entry", script)
        self.assertNotIn("DEPENDENCY NtQueryInformationFile", script)

    def test_unstable_statuses_do_not_pass(self):
        native_txt, wani_txt = self._build_native_and_wani_file_scenario()
        native = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        wani = trace_ir.parse_wani_trace(wani_txt, self.reg)
        changed = deepcopy(native)
        changed.calls[-1].status = "c0000008"
        result = differ.compare_traces([native, changed], [wani, wani], self.reg, work_dir="C:\\work")
        self.assertEqual(result["outcome"], "inconclusive")
        self.assertIn("unstable", [finding["category"] for finding in result["findings"]])

    def test_pending_calls_still_compare_inputs_and_status(self):
        native_txt, wani_txt = self._build_native_and_wani_file_scenario()
        native = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        wani = trace_ir.parse_wani_trace(wani_txt, self.reg)
        native.calls[1].status = "00000103"
        native.calls[1].async_pending = True
        wani.calls[1].status = "c0000008"
        result = differ.compare_traces([native], [wani], self.reg, work_dir="C:\\work")
        self.assertEqual([f["category"] for f in result["findings"]], ["status_mismatch"])
        wani.calls[1].status = "00000103"
        wani.calls[1].async_pending = True
        wani.calls[1].outputs = []
        self.assertEqual(differ.compare_traces([native], [wani], self.reg, work_dir="C:\\work")["outcome"], "match")

    def test_handle_outputs_and_object_origins_are_compared(self):
        native_txt, wani_txt = self._build_native_and_wani_file_scenario()
        native = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        wani = trace_ir.parse_wani_trace(wani_txt, self.reg)
        wani.calls[0].outputs[0].value = 0
        differences = differ.compare_param_lists(native.calls[0].outputs, wani.calls[0].outputs, "out")
        self.assertEqual([difference.location for difference in differences], ["out[0](result)"])
        wani.calls[0].outputs[0].value = 0x7004
        wani.calls[2].inputs[0].handle_origin = {**wani.calls[2].inputs[0].handle_origin, "path": "C:\\other.txt"}
        wani.calls[2].status = "c0000008"
        result = differ.compare_traces([native], [wani], self.reg, work_dir="C:\\work")
        self.assertEqual([f["category"] for f in result["findings"]], ["input_translation_mismatch"])

    def test_standard_handles_keep_their_stream_identity(self):
        native = trace_ir.parse_dtrace_capture([
            "STD_HANDLE stdout 40\nSTD_HANDLE stderr 44\n"
            "E 10:1 100 10 1 NtClose 40\nR 10:1 110 10 1 NtClose 00000000 0\n"
        ], self.reg)
        for handle, expected in ((0xFFFFFFF0, "match"), (0xFFFFFFF1, "path_difference")):
            with self.subTest(handle=handle):
                wani = trace_ir.parse_wani_trace("\n".join(map(json.dumps, [
                    {"kind": "scope", "phase": "begin", "tid": 1},
                    {"kind": "call", "api": "NtClose", "in": [{"i": 0, "raw": handle}], "status": "00000000"},
                    {"kind": "scope", "phase": "end", "tid": 1},
                ])), self.reg)
                self.assertEqual(differ.compare_traces([native], [wani], self.reg)["outcome"], expected)

    def test_invalid_observations_do_not_pass_or_report_instrumentation_as_a_bug(self):
        native_txt, wani_txt = self._build_native_and_wani_file_scenario()
        native = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        for eof in (12, 99):
            _, wani_txt = self._build_native_and_wani_file_scenario(wani_eof=eof)
            wani = trace_ir.parse_wani_trace(wani_txt, self.reg)
            for verdict in ("unstable", "instrumentation_difference"):
                with self.subTest(eof=eof, verdict=verdict):
                    result = differ.compare_traces(
                        [native], [wani], self.reg, work_dir="C:\\work",
                        observations={"stdout": {"verdict": verdict}},
                    )
                    self.assertEqual(result["outcome"], "inconclusive")

    def test_paths_use_capture_working_directory(self):
        native_txt, wani_txt = self._build_native_and_wani_file_scenario(wani_eof=99)
        capture_dir = "C:\\out\\native-1\\pass2-shard-2"
        old_path = "\\??\\C:\\work\\input\\payload.txt".encode("utf-16-le")
        new_path = ("\\??\\" + capture_dir + "\\input\\payload.txt").encode("utf-16-le")
        native_txt = native_txt.replace(
            _format_tracemem(old_path), _format_tracemem(new_path),
        ).replace(f"oa_path {len(old_path)} {len(old_path)}", f"oa_path {len(new_path)} {len(new_path)}")
        native = trace_ir.parse_dtrace_capture([native_txt], self.reg, shard_work_dirs=[capture_dir])
        wani = trace_ir.parse_wani_trace(wani_txt, self.reg)
        result = differ.compare_traces(
            [native], [wani], self.reg, work_dir="C:\\out\\native-1\\pass1-discovery",
        )
        self.assertEqual([finding["category"] for finding in result["findings"]], ["output_field_mismatch"])
        finding = result["findings"][0]
        sliced = repro_mod.extract_causal_slice(finding, native)
        self.assertEqual(sliced.fixture_relpaths, ["input/payload.txt"])
        source, issues = repro_mod.synthesize_repro_c(sliced.calls, finding, self.reg)
        self.assertEqual(issues, [])
        self.assertIn('L"input\\\\payload.txt", 1)', source)

    def test_each_shard_uses_its_own_scope_window(self):
        shards = [
            "S 100 10 begin\nE 10:1 110 10 1 NtClose 1234\n"
            "R 10:1 120 10 1 NtClose c0000008 0\nS 150 10 end\n",
            "E 20:1 900 20 1 NtClose 1234\nR 20:1 910 20 1 NtClose c0000008 0\n"
            "S 1000 20 begin\nE 20:2 1010 20 1 NtClose 1234\n"
            "R 20:2 1020 20 1 NtClose c0000008 0\nS 1050 20 end\n"
            "E 20:3 1100 20 1 NtClose 1234\nR 20:3 1110 20 1 NtClose c0000008 0\n",
        ]
        trace = trace_ir.parse_dtrace_capture(shards, self.reg)
        self.assertFalse(trace.incomplete)
        self.assertEqual([call.phase for call in trace.calls], ["main", "init", "main", "exit"])
        scoped = diff_pe._slice_trace_to_repro_markers(trace)
        self.assertEqual([call.source_shard for call in scoped.calls], [1, 2])
        self.assertEqual([call.call_index for call in scoped.calls], [0, 1])
        incomplete = trace_ir.parse_dtrace_capture([shards[0], shards[1].replace("S 1050 20 end\n", "")], self.reg)
        self.assertTrue(incomplete.incomplete)

    def _build_native_and_wani_file_scenario(self, *, wani_eof: int = 12, wani_status: str = "00000000", wani_share: int = 1):
        """Construct realistic Pass-2 DTrace and WANI JSONL traces for:
        NtCreateFile(payload.txt) -> NtWriteFile -> NtQueryInformationFile(FileStandardInformation) -> NtClose
        """
        win_path = "\\??\\C:\\work\\input\\payload.txt".encode("utf-16-le")
        payload = b"hello wani!!"
        native_std_info = _make_file_standard_info(alloc=4096, eof=12, links=1, del_pend=0, is_dir=0)
        wani_std_info = _make_file_standard_info(alloc=8192, eof=wani_eof, links=1, del_pend=0, is_dir=0)

        native_dtrace = (
            "READY\n"
            # Call 0: NtCreateFile -> handle 0x100
            "E 10:1 1000 10 1 NtCreateFile 7000 80100080 7100 7200 0 80 1 1 20 0 0\n"
            "PI 10:1 2 oa 0 40 7120\n"
            f"PM 10:1 in 2 oa_path {len(win_path)} {len(win_path)}\n"
            + _format_tracemem(win_path)
            + "END_MEM\n"
            "R 10:1 1050 10 1 NtCreateFile 00000000 0\n"
            "PO 10:1 0 u64 100\n"
            "PO 10:1 3 iosb 00000000 1\n"
            # Call 1: NtWriteFile on handle 0x100
            "E 10:2 2000 10 1 NtWriteFile 100 0 0 0 7200 7300 c 0 0\n"
            f"PM 10:2 in 5 buf {len(payload)} {len(payload)}\n"
            + _format_tracemem(payload)
            + "END_MEM\n"
            "R 10:2 2050 10 1 NtWriteFile 00000000 0\n"
            "PO 10:2 4 iosb 00000000 12\n"
            # Call 2: NtQueryInformationFile(FileStandardInformation=5) on handle 0x100
            "E 10:3 3000 10 1 NtQueryInformationFile 100 7200 7400 18 5\n"
            "R 10:3 3050 10 1 NtQueryInformationFile 00000000 0\n"
            "PO 10:3 1 iosb 00000000 24\n"
            f"PM 10:3 out 2 buf {len(native_std_info)} {len(native_std_info)}\n"
            + _format_tracemem(native_std_info)
            + "END_MEM\n"
            # Call 3: NtClose(0x100)
            "E 10:4 4000 10 1 NtClose 100\n"
            "R 10:4 4050 10 1 NtClose 00000000 0\n"
        )

        wani_events = [
            {"kind": "scope", "phase": "begin", "pid": 99, "tid": 1, "ts": 500, "image": "C:\\test.exe"},
            {
                "kind": "call", "seq": 1, "pid": 99, "tid": 1, "depth": 0, "phase": "main",
                "ts_enter": 1000, "ts_leave": 1050, "api": "NtCreateFile", "id": 28,
                "status": "00000000", "ret": "0x0", "async_pending": False,
                "in": [
                    {"i": 1, "raw": "0x80100080"},
                    {"i": 2, "raw": "0x5000", "root": "0x0", "attr": "0x40", "path": "\\??\\C:\\input\\payload.txt"},
                    {"i": 4, "raw": "0x0"},
                    {"i": 5, "raw": "0x80"},
                    {"i": 6, "raw": hex(wani_share)},
                    {"i": 7, "raw": "0x1"},
                    {"i": 8, "raw": "0x20"},
                    {"i": 9, "raw": "0x0"},
                    {"i": 10, "raw": "0x0"},
                ],
                "out": [
                    {"i": 0, "raw": "0x5010", "val": "0x7004"},
                    {"i": 3, "raw": "0x5020", "iosb_status": "00000000", "iosb_info": 1},
                ],
            },
            {
                "kind": "call", "seq": 2, "pid": 99, "tid": 1, "depth": 0, "phase": "main",
                "ts_enter": 2000, "ts_leave": 2050, "api": "NtWriteFile", "id": 166,
                "status": "00000000", "ret": "0x0", "async_pending": False,
                "in": [
                    {"i": 0, "raw": "0x7004"},
                    {"i": 1, "raw": "0x0"},
                    {"i": 2, "raw": "0x0"},
                    {"i": 3, "raw": "0x0"},
                    {"i": 5, "raw": "0x5100", "total_len": len(payload), "hex": payload.hex()},
                    {"i": 6, "raw": hex(len(payload))},
                    {"i": 7, "raw": "0x0"},
                    {"i": 8, "raw": "0x0"},
                ],
                "out": [
                    {"i": 4, "raw": "0x5020", "iosb_status": "00000000", "iosb_info": 12},
                ],
            },
            {
                "kind": "call", "seq": 3, "pid": 99, "tid": 1, "depth": 0, "phase": "main",
                "ts_enter": 3000, "ts_leave": 3050, "api": "NtQueryInformationFile", "id": 103,
                "status": wani_status, "ret": "0x" + wani_status, "async_pending": False,
                "in": [
                    {"i": 0, "raw": "0x7004"},
                    {"i": 3, "raw": "0x18"},
                    {"i": 4, "raw": "0x5"},
                ],
                "out": [
                    {"i": 1, "raw": "0x5020", "iosb_status": wani_status, "iosb_info": 24},
                    {"i": 2, "raw": "0x5200", "total_len": len(wani_std_info), "hex": wani_std_info.hex()},
                ],
            },
            {
                "kind": "call", "seq": 4, "pid": 99, "tid": 1, "depth": 0, "phase": "main",
                "ts_enter": 4000, "ts_leave": 4050, "api": "NtClose", "id": 20,
                "status": "00000000", "ret": "0x0", "async_pending": False,
                "in": [{"i": 0, "raw": "0x7004"}],
                "out": [],
            },
            {"kind": "scope", "phase": "end", "pid": 99, "tid": 1, "ts": 5000, "exit_code": 0},
        ]
        wani_jsonl = "\n".join(json.dumps(e) for e in wani_events) + "\n"
        return native_dtrace, wani_jsonl

    def test_exact_match_ignores_volatile_allocation_size_and_raw_handles(self):
        native_txt, wani_txt = self._build_native_and_wani_file_scenario(wani_eof=12)
        nt = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        wt = trace_ir.parse_wani_trace(wani_txt, self.reg)

        self.assertEqual(len(nt.calls), 4)
        self.assertEqual(len(wt.calls), 4)
        # Handle lineage linked raw 0x100 (native) and 0x7004 (wani) both to H#1
        self.assertEqual(nt.calls[0].created_handle, "H#1")
        self.assertEqual(wt.calls[0].created_handle, "H#1")
        self.assertIn("H#1", nt.calls[2].used_handles)
        self.assertEqual(nt.handles["H#1"].mutator_calls, [1])

        res = differ.compare_traces([nt], [wt], self.reg, work_dir="C:\\work")
        self.assertEqual(res["outcome"], "match")
        self.assertEqual(res["finding_counts"]["total"], 0)
        self.assertEqual(res["coverage"]["matched_count"], 4)

    def test_output_field_mismatch_detected_with_exact_struct_field_path(self):
        native_txt, wani_txt = self._build_native_and_wani_file_scenario(wani_eof=99)
        nt = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        wt = trace_ir.parse_wani_trace(wani_txt, self.reg)

        res = differ.compare_traces([nt], [wt], self.reg, work_dir="C:\\work")
        self.assertEqual(res["outcome"], "difference")
        self.assertEqual(res["finding_counts"]["high"], 1)
        f = res["findings"][0]
        self.assertEqual(f["category"], "output_field_mismatch")
        self.assertEqual(f["api"], "NtQueryInformationFile")
        self.assertEqual(f["info_class_name"], "FileStandardInformation")
        self.assertEqual(f["diffs"][0]["location"], "out[2](buffer).FILE_STANDARD_INFORMATION.EndOfFile")
        self.assertEqual(f["diffs"][0]["native_value"], 12)
        self.assertEqual(f["diffs"][0]["wani_value"], 99)

    def test_input_translation_mismatch_separated_from_ntapi_status_bug(self):
        native_txt, wani_txt = self._build_native_and_wani_file_scenario(wani_share=7)
        nt = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        wt = trace_ir.parse_wani_trace(wani_txt, self.reg)

        res = differ.compare_traces([nt], [wt], self.reg, work_dir="C:\\work")
        self.assertEqual(res["outcome"], "path_difference")
        f = res["findings"][0]
        self.assertEqual(f["category"], "input_translation_mismatch")
        self.assertEqual(f["severity"], "medium")
        self.assertEqual(f["api"], "NtCreateFile")

    def test_process_basic_info_normalizes_pid_and_peb_pointer(self):
        n_pbi = _make_process_basic_info(0x103, 0x7ff612340000, 0xF, 8, 1234, 500)
        w_pbi = _make_process_basic_info(0x103, 0x000000401000, 0x1, 8, 7, 0)
        n_dec = trace_ir.decode_struct_bytes("PROCESS_BASIC_INFORMATION", n_pbi, self.reg)
        w_dec = trace_ir.decode_struct_bytes("PROCESS_BASIC_INFORMATION", w_pbi, self.reg)
        self.assertIsNotNone(n_dec)
        self.assertEqual(n_dec["fields"]["ExitStatus"]["value"], 0x103)
        self.assertEqual(w_dec["fields"]["ExitStatus"]["value"], 0x103)

    def test_path_length_dependent_infoclass_allows_different_nonzero_return_lengths(self):
        native_txt = (
            "READY\n"
            "E 10:1 100 10 1 NtQueryInformationProcess ffffffffffffffff 1b 0 0 7000\n"
            "R 10:1 110 10 1 NtQueryInformationProcess c0000004 0\n"
            "PO 10:1 4 u32 a0\n"  # 160 bytes
        )
        wani_ok = json.dumps({
            "kind": "call", "seq": 1, "pid": 1, "tid": 1, "depth": 0, "phase": "main",
            "ts_enter": 100, "ts_leave": 110, "api": "NtQueryInformationProcess", "id": 104,
            "status": "c0000004", "ret": "0xc0000004", "async_pending": False,
            "in": [{"i": 0, "raw": "0xffffffffffffffff"}, {"i": 1, "raw": "0x1b"}, {"i": 3, "raw": "0x0"}],
            "out": [{"i": 2, "raw": "0x0"}, {"i": 4, "raw": "0x5000", "val": "0x4e"}],  # 78 bytes
        }) + "\n"
        wani_ok = (
            json.dumps({"kind": "scope", "phase": "begin", "tid": 1}) + "\n"
            + wani_ok + json.dumps({"kind": "scope", "phase": "end", "tid": 1}) + "\n"
        )
        nt = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        wt = trace_ir.parse_wani_trace(wani_ok, self.reg)
        res = differ.compare_traces([nt], [wt], self.reg)
        self.assertEqual(res["scope_mode"], "symmetric_full_process")
        self.assertEqual(res["outcome"], "match")

        # Zero returned length on WANI when native returned 160 MUST still be flagged!
        wani_zero = wani_ok.replace('"0x4e"', '"0x0"')
        wt_zero = trace_ir.parse_wani_trace(wani_zero, self.reg)
        res_zero = differ.compare_traces([nt], [wt_zero], self.reg)
        self.assertEqual(res_zero["outcome"], "difference")
        self.assertEqual(res_zero["findings"][0]["category"], "output_field_mismatch")

    def test_symmetric_scoping_keeps_both_sides_full_process_when_native_unscoped(self):
        native_txt = (
            "READY\n"
            "E 10:1 100 10 1 NtClose 10\n"
            "R 10:1 110 10 1 NtClose 00000000 0\n"
        )
        wani_txt = "\n".join([
            json.dumps({
                "kind": "call", "seq": 1, "pid": 1, "tid": 1, "depth": 0, "phase": "init",
                "ts_enter": 50, "ts_leave": 60, "api": "NtClose", "id": 20,
                "status": "00000000", "ret": "0x0", "async_pending": False,
                "in": [{"i": 0, "raw": "0x10"}], "out": [],
            }),
            json.dumps({"kind": "scope", "phase": "begin", "pid": 1, "tid": 1, "ts": 100, "image": "C:\\a.exe"}),
            json.dumps({"kind": "scope", "phase": "end", "pid": 1, "tid": 1, "ts": 200, "exit_code": 0}),
        ]) + "\n"
        nt = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        wt = trace_ir.parse_wani_trace(wani_txt, self.reg)
        res = differ.compare_traces([nt], [wt], self.reg)
        self.assertEqual(res["scope_mode"], "symmetric_full_process")
        self.assertEqual(res["outcome"], "match")


class ReproducerAndReportTests(unittest.TestCase):
    def setUp(self):
        self.reg = dtrace_gen.load_registry()

    def test_c_wstring_literals_preserve_utf16_code_units(self):
        compiler = (shutil.which("cl.exe") if sys.platform == "win32" else None) or shutil.which("clang") or shutil.which("gcc")
        if not compiler:
            self.skipTest("A C compiler is required to verify UTF-16 literals")
        program = ["#include <wchar.h>", "int main(void) {", "if (sizeof(wchar_t) != 2) return 99;"]
        samples = ("", "ASCII", "中a", "éF", "😀f", 'C:\\中文\\résumé-😀.txt', 'quote"\\\n\x00f\x1fa')
        for index, value in enumerate(samples):
            utf16 = value.encode("utf-16-le") + b"\x00\x00"
            units = [int.from_bytes(utf16[i:i + 2], "little") for i in range(0, len(utf16), 2)]
            expected = ", ".join(f"0x{unit:04x}" for unit in units)
            program.extend([
                "{",
                f"const wchar_t actual[] = {repro_mod._c_wstring_literal(value)};",
                f"const wchar_t expected[] = {{ {expected} }};",
                f"if (sizeof(actual) != sizeof(expected)) return {index + 1};",
                "for (unsigned i = 0; i < sizeof(expected) / sizeof(expected[0]); ++i)",
                f"    if (actual[i] != expected[i]) return {index + 1};",
                "}",
            ])
        program.extend(["return 0;", "}"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, executable = root / "literal.c", root / "literal.exe"
            source.write_text("\n".join(program), encoding="ascii")
            if Path(compiler).name.lower() == "cl.exe":
                arguments = [compiler, "/nologo", "/WX", str(source), f"/Fe:{executable}"]
            else:
                arguments = [compiler, "-Werror", "-fshort-wchar", str(source), "-o", str(executable)]
            compiled = subprocess.run(arguments, cwd=root, capture_output=True, check=False)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            completed = subprocess.run([str(executable)], capture_output=True, check=False)
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_incomplete_or_oversized_buffers_do_not_reach_the_oracle(self):
        for case in ("truncated_input", "oversized_output"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                native, _, result = self._make_diverging_trace()
                if case == "truncated_input":
                    payload = next(p for p in native.calls[1].inputs if p.kind == "in_buffer")
                    payload.bytes_hex = payload.bytes_hex[:4]
                    payload.truncated = True
                else:
                    length = next(p for p in native.calls[2].inputs if p.index == 3)
                    length.raw = length.value = 131072
                with patch.object(diff_pe, "_make_live_repro_oracle") as oracle:
                    generated = repro_mod.generate_repro_for_finding(
                        result["findings"][0], native, self.reg, Path(directory),
                        work_dir="C:\\work", oracle=oracle,
                    )
                    self.assertEqual(generated.status, "synthesis_unsupported")
                    oracle.assert_not_called()

    def test_reproducer_fixtures_preserve_runtime_paths(self):
        native, _, result = self._make_diverging_trace()
        finding = result["findings"][0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture_dir = root / "pass2-shard-1"
            fixture = capture_dir / "input" / "payload.txt"
            fixture.parent.mkdir(parents=True)
            fixture.write_bytes(b"fixture contents")
            for call in native.calls:
                call.work_dir = str(capture_dir)
                for param in call.inputs:
                    if param.kind == "object_attributes":
                        param.value["path"] = str(fixture)
            generated = repro_mod.generate_repro_for_finding(
                finding, native, self.reg, root / "reproducers",
                fixture_source_root=root / "wrong-directory",
            )
            self.assertEqual(generated.status, "verification_skipped_offline")
            bundle = Path(generated.repro_dir)
            self.assertIn('input = "input"', Path(generated.repro_toml).read_text())
            workdir = root / "verify"
            diff_pe._prepare_workdir(workdir, bundle / "input")
            self.assertEqual((workdir / "input" / "payload.txt").read_bytes(), b"fixture contents")
            self.assertFalse((workdir / "input" / "input").exists())

    def test_live_oracle_requires_original_status_and_field_values(self):
        native, wani, result = self._make_diverging_trace()
        finding = result["findings"][0]

        def native_capture(**kwargs):
            stdout = kwargs["run_dir"] / "pass1-discovery" / "stdout.bin"
            stdout.parent.mkdir(parents=True, exist_ok=True)
            stdout.write_bytes(b"REPRO_TARGET api=NtQueryInformationFile status=0x00000000\n")
            return native, {"exit_code": 0}, {}

        def wani_capture(**kwargs):
            stdout = kwargs["run_dir"] / "stdout.bin"
            stdout.parent.mkdir(parents=True, exist_ok=True)
            stdout.write_bytes(b"REPRO_TARGET api=NtQueryInformationFile status=0x00000000\n")
            return wani, {"exit_code": 0}

        changed_value = deepcopy(finding)
        changed_value["diffs"][0]["wani_value"] = 100
        changed_status = deepcopy(finding)
        changed_status["native_status"] = "c000000d"
        incomplete = deepcopy(result)
        incomplete["trace_incomplete"] = True
        cases = [
            (result, True),
            ({**result, "findings": [changed_value]}, False),
            ({**result, "findings": [changed_status]}, False),
            (incomplete, False),
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "repro.exe").touch()
            compiled = subprocess.CompletedProcess([], 0, "", "")
            with (
                patch.object(diff_pe.subprocess, "run", return_value=compiled),
                patch.object(diff_pe, "capture_native_two_pass", side_effect=native_capture),
                patch.object(diff_pe, "capture_wani_pe", side_effect=wani_capture),
            ):
                oracle = diff_pe._make_live_repro_oracle(
                    wani_exe=root / "wani.exe", registry=self.reg,
                    available_probes={finding["api"]}, unknown_args_by_api={}, timeout=1,
                )
                for comparison, expected in cases:
                    with self.subTest(findings=comparison["findings"], incomplete=comparison["trace_incomplete"]):
                        with patch.object(diff_pe.differ, "compare_traces", return_value=comparison):
                            verified = oracle(root, finding)
                        self.assertEqual(verified.reproduced, expected)
                        self.assertEqual(verified.matched_repeats, 2 if expected else 0)

    def test_same_finding_requires_all_original_differences(self):
        _, _, result = self._make_diverging_trace()
        finding = result["findings"][0]
        expected = deepcopy(finding)
        expected["diffs"].append({
            "location": "out[1](iosb).Status", "semantic": "exact",
            "native_value": "00000000", "wani_value": "c0000008",
        })
        self.assertFalse(diff_pe._same_finding(expected, finding))
        self.assertTrue(diff_pe._same_finding(finding, expected))


    def _make_diverging_trace(self):
        helper = TraceIRAndDifferTests()
        helper.reg = self.reg
        native_txt, wani_txt = helper._build_native_and_wani_file_scenario(wani_eof=99)
        nt = trace_ir.parse_dtrace_capture([native_txt], self.reg)
        wt = trace_ir.parse_wani_trace(wani_txt, self.reg)
        diff = differ.compare_traces([nt], [wt], self.reg, work_dir="C:\\work")
        return nt, wt, diff

    def test_causal_slice_c_synthesis_and_clang_syntax_check(self):
        nt, _, diff = self._make_diverging_trace()
        finding = diff["findings"][0]
        sl = repro_mod.extract_causal_slice(finding, nt, work_dir="C:\\work")
        # Should include NtCreateFile (creator), NtWriteFile (mutator), and NtQueryInformationFile (target),
        # and EXCLUDE the trailing NtClose!
        self.assertEqual([c.api for c in sl.calls], ["NtCreateFile", "NtWriteFile", "NtQueryInformationFile"])
        self.assertEqual(sl.fixture_relpaths, ["input/payload.txt"])

        c_src, issues = repro_mod.synthesize_repro_c(sl.calls, finding, self.reg, work_dir="C:\\work")
        self.assertEqual(issues, [])
        self.assertIn("NtCreateFile", c_src)
        self.assertIn("NtQueryInformationFile", c_src)

        # Verify generated C compiles cleanly against Wine x64 Windows headers with Clang!
        clang = registry_mod.find_clang()
        if clang and (ROOT / "third_party/wine/include/windows.h").is_file():
            proc = subprocess.run(
                [
                    clang,
                    "--target=x86_64-w64-windows-gnu",
                    "-fsyntax-only",
                    "-Wall",
                    "-D_WIN32",
                    "-D_WIN64",
                    f"-I{ROOT / 'third_party/wine/include'}",
                    "-x",
                    "c",
                    "-",
                ],
                input=c_src,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"Synthesized repro.c failed Clang syntax check:\n{proc.stderr}\n{c_src}")

    def test_ddmin_minimizes_calls_and_emits_verified_minimized(self):
        nt, _, diff = self._make_diverging_trace()
        finding = diff["findings"][0]

        def mock_oracle(repro_dir: Path, _finding: dict) -> repro_mod.OracleResult:
            # Simulate a bug that reproduces with NtCreateFile + NtQueryInformationFile even without NtWriteFile!
            text = (repro_dir / "repro.c").read_text(encoding="utf-8")
            has_create = "p_NtCreateFile(" in text
            has_query = "p_NtQueryInformationFile(" in text
            return repro_mod.OracleResult(
                compiled=True,
                reproduced=(has_create and has_query),
                matched_repeats=2 if (has_create and has_query) else 0,
                total_repeats=2,
            )

        with tempfile.TemporaryDirectory() as tmp:
            res = repro_mod.generate_repro_for_finding(
                finding, nt, self.reg, Path(tmp), work_dir="C:\\work", oracle=mock_oracle
            )
            self.assertEqual(res.status, "verified_minimized")
            self.assertEqual(res.sliced_calls, 3)
            self.assertEqual(res.minimized_calls, 2)  # NtWriteFile eliminated by ddmin!
            self.assertTrue(Path(res.repro_c).is_file())
            self.assertTrue(Path(res.repro_toml).is_file())
            final_c = Path(res.repro_c).read_text(encoding="utf-8")
            self.assertNotIn("p_NtWriteFile(", final_c)

    def test_failed_repro_still_produces_diagnostic_report_json_and_md(self):
        nt, _, diff = self._make_diverging_trace()
        finding = diff["findings"][0]

        def failing_oracle(_repro_dir: Path, _finding: dict) -> repro_mod.OracleResult:
            return repro_mod.OracleResult(
                compiled=True,
                reproduced=False,
                matched_repeats=0,
                total_repeats=2,
                error="Divergence vanished when replayed standalone",
            )

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            rres = repro_mod.generate_repro_for_finding(
                finding, nt, self.reg, out / "reproducers", work_dir="C:\\work", oracle=failing_oracle
            )
            self.assertEqual(rres.status, "repro_did_not_reproduce")
            self.assertTrue(rres.failure_reasons)
            self.assertTrue(Path(rres.slice_json).is_file())

            payload = report_mod.build_report_payload(
                metadata={"executable": "C:\\app.exe", "backend": "wani-run-pe", "repetitions": 2},
                diff_result=diff,
                repro_results=[rres.to_dict()],
            )
            jp, mp = report_mod.write_reports(out, payload)
            self.assertTrue(jp.is_file() and mp.is_file())
            md = mp.read_text(encoding="utf-8")
            self.assertIn("repro_did_not_reproduce", md)
            self.assertIn("Registered NTAPI Coverage Matrix", md)
            self.assertIn("FILE_STANDARD_INFORMATION.EndOfFile", md)
            self.assertIn("Failure / Diagnostic Reasons", md)

    def test_offline_cli_analyze_always_writes_reports_even_on_error(self):
        helper = TraceIRAndDifferTests()
        helper.reg = self.reg
        native_txt, wani_txt = helper._build_native_and_wani_file_scenario(wani_eof=42)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            n_path = base / "native-shard-1.txt"
            w_path = base / "wani.jsonl"
            out_ok = base / "out-ok"
            n_path.write_text(native_txt, encoding="utf-8")
            w_path.write_text(wani_txt, encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable, str(TOOL / "diff_pe.py"), "analyze",
                    "--native-trace", str(n_path),
                    "--wani-trace", str(w_path),
                    "--work-dir", "C:\\work",
                    "--output", str(out_ok),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
            self.assertTrue((out_ok / "report.json").is_file())
            self.assertTrue((out_ok / "report.md").is_file())
            rep = json.loads((out_ok / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["outcome"], "difference")
            self.assertEqual(rep["reproducer_summary"]["offline_synthesized"], 1)

            # Error case: missing native trace file MUST STILL emit report.json & report.md!
            out_err = base / "out-err"
            proc_err = subprocess.run(
                [
                    sys.executable, str(TOOL / "diff_pe.py"), "analyze",
                    "--native-trace", str(base / "does-not-exist.txt"),
                    "--wani-trace", str(w_path),
                    "--output", str(out_err),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_err.returncode, 3)
            self.assertTrue((out_err / "report.json").is_file())
            self.assertTrue((out_err / "report.md").is_file())
            err_rep = json.loads((out_err / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(err_rep["outcome"], "error")
            self.assertIsNotNone(err_rep["error"])

    def test_unobserved_external_handle_honestly_reports_missing_precondition(self):
        # Call uses handle 0x860 whose creator was never observed in the trace
        raw = (
            "READY\n"
            "E 10:1 100 10 1 NtQueryVolumeInformationFile 860 7000 7100 8 4\n"
            "R 10:1 110 10 1 NtQueryVolumeInformationFile 00000000 0\n"
            "PO 10:1 1 iosb 00000000 8\n"
        )
        nt = trace_ir.parse_dtrace_capture([raw], self.reg)
        finding = {
            "finding_id": "F-ext-handle",
            "api": "NtQueryVolumeInformationFile",
            "category": "output_field_mismatch",
            "summary": "DeviceType differs",
            "native_call_index": 0,
            "wani_call_index": 0,
        }
        oracle_called = False

        def should_not_run(_d, _f):
            nonlocal oracle_called
            oracle_called = True
            return repro_mod.OracleResult(True, True, 2, 2)

        with tempfile.TemporaryDirectory() as tmp:
            res = repro_mod.generate_repro_for_finding(
                finding, nt, self.reg, Path(tmp), oracle=should_not_run
            )
            self.assertEqual(res.status, "missing_precondition")
            self.assertFalse(oracle_called)
            self.assertIsNone(res.repro_c)
            self.assertTrue(any("H#ext_860" in r for r in res.failure_reasons))

    def test_repro_marker_slicer_isolates_repro_window_from_loader_noise(self):
        raw = (
            "READY\n"
            "E 10:1 100 10 1 NtClose 40\n"
            "R 10:1 110 10 1 NtClose 00000000 0\n"
            "E 10:2 200 10 1 NtClose ffffffffffffd853\n"
            "R 10:2 210 10 1 NtClose c0000008 0\n"
            "E 10:3 300 10 1 NtQuerySystemTime 7000\n"
            "R 10:3 310 10 1 NtQuerySystemTime 00000000 0\n"
            "E 10:4 400 10 1 NtClose ffffffffffffd852\n"
            "R 10:4 410 10 1 NtClose c0000008 0\n"
            "E 10:5 500 10 1 NtClose 44\n"
            "R 10:5 510 10 1 NtClose 00000000 0\n"
        )
        tr = trace_ir.parse_dtrace_capture([raw], self.reg)
        sliced = diff_pe._slice_trace_to_repro_markers(tr)
        self.assertEqual([c.api for c in sliced.calls], ["NtQuerySystemTime"])


if __name__ == "__main__":
    unittest.main()
