# SPDX-License-Identifier: Apache-2.0
import unittest

from run import Call, Trace, compare, guest_trace, native_trace


class DifferentialTraceTests(unittest.TestCase):
    def test_native_uses_timestamps_to_scope_cpu_buffers(self):
        raw = """ready
50 end 6
20 return 6 NtClose C0000008
10 begin 6
15 entry 6 NtClose
25 entry 7 NtClose
30 return 7 NtClose 00000000
55 entry 7 NtClose
60 return 7 NtClose 00000000
"""
        trace = native_trace(raw)
        self.assertEqual(trace.main, 6)
        self.assertEqual(trace.calls, [Call(6, "NtClose", "c0000008"), Call(7, "NtClose", "00000000")])
        self.assertFalse(trace.incomplete)
        with self.assertRaises(ValueError):
            native_trace("ready\n10 begin 6")

    def test_guest_extracts_records_from_binary_stderr(self):
        record = b"\x1eWANI-NT %08x %08x %08x!%s\n"
        raw = (record % (1, 0, 0, b"M") + b"\0message" + record % (2, 3, 0, b"E")
               + record % (2, 3, 0xC0000008, b"R") + b"\xff" + record % (1, 1, 0, b"M"))
        trace, stderr = guest_trace(raw, {3: "NtClose"})
        self.assertEqual(trace.main, 1)
        self.assertEqual(trace.calls, [Call(2, "NtClose", "c0000008")])
        self.assertEqual(stderr, b"\0message\xff")

    def test_nested_native_call_survives_and_context_transfer_does_not_consume_later_calls(self):
        trace = native_trace("""10 begin 6
11 entry 6 NtReadFile
12 entry 6 NtQueryInformationToken
13 entry 7 NtContinue
14 entry 7 NtCallbackReturn
14 entry 7 NtClose
15 return 6 NtQueryInformationToken C0000008
16 return 7 NtClose 00000000
17 return 6 NtReadFile 00000000
18 entry 7 NtTerminateThread
20 end 6
""")
        self.assertEqual(trace.calls, [
            Call(6, "NtQueryInformationToken", "c0000008", ("NtReadFile",)),
            Call(7, "NtClose", "00000000"),
            Call(6, "NtReadFile", "00000000"),
        ])
        self.assertEqual([event.name for event in trace.unpaired], ["NtContinue", "NtCallbackReturn", "NtTerminateThread"])
        self.assertFalse(trace.incomplete)

    def test_mismatched_return_is_inconclusive_and_later_call_is_retained(self):
        trace = native_trace("""10 begin 6
11 entry 6 NtReadFile
12 return 6 NtClose 00000000
13 entry 6 NtWriteFile
14 return 6 NtWriteFile 00000000
20 end 6
""")
        self.assertTrue(trace.incomplete)
        self.assertEqual(trace.calls, [Call(6, "NtWriteFile", "00000000")])
        obs = {"exit_code": 0}
        guest = Trace(1, [], [Call(1, "NtWriteFile", "00000000")], [], False)
        report = compare([(trace, obs)], [(guest, obs)], [obs], {2: "NtWriteFile"}, {"NtWriteFile"}, set())
        self.assertTrue(report["trace_incomplete"])
        self.assertEqual(report["outcome"], "inconclusive")

    def test_nested_difference_is_reported_without_promoting_it_to_outer_difference(self):
        native = [Call(100, "NtClose", "00000000"), Call(100, "NtClose", "c0000008", ("NtReadFile",))]
        guest = [Call(1, "NtClose", "00000000"), Call(1, "NtClose", "00000000", ("NtReadFile",))]
        report = self.compare(native, guest)
        self.assertEqual(report["ntapi"]["NtClose"]["verdict"], "match")
        self.assertEqual(report["ntapi_all_depths"]["NtClose"]["verdict"], "status_difference")
        self.assertEqual(report["outcome"], "nested_difference")

    def test_guest_helper_without_a_native_probe_does_not_change_the_verdict(self):
        native = [Call(100, "NtClose", "00000000")]
        guest = [Call(1, "NtClose", "00000000"), Call(1, "NtCurrentTeb", "00010000", ("NtClose",))]
        report = self.compare(native, guest)
        self.assertEqual(report["nested_guest_only"], ["NtCurrentTeb"])
        self.assertEqual(report["outcome"], "match")

    def test_worker_ids_and_interleaving_do_not_affect_comparison(self):
        good, invalid = "00000000", "c0000008"
        native = [Call(100, "NtClose", good), Call(33, "NtClose", invalid), Call(63, "NtClose", good)]
        guest = [Call(19, "NtClose", good), Call(1, "NtClose", good), Call(2, "NtClose", invalid)]
        report = self.compare(native, guest)
        self.assertEqual(report["outcome"], "match")

    def test_status_count_and_unstable_trace_are_distinct(self):
        native = [Call(100, "NtClose", "c0000008")]
        guest = [Call(1, "NtClose", "00000000")]
        report = self.compare(native, guest)
        self.assertEqual(report["ntapi"]["NtClose"]["verdict"], "status_difference")
        self.assertEqual(report["outcome"], "difference")
        report = self.compare(native, guest * 2)
        self.assertEqual(report["ntapi"]["NtClose"]["verdict"], "count_difference")
        self.assertEqual(report["outcome"], "path_difference")
        report = self.compare(native, guest, second_native=[])
        self.assertEqual(report["ntapi"]["NtClose"]["verdict"], "unstable")
        self.assertEqual(report["outcome"], "inconclusive")

    def test_plain_guest_control_prevents_a_false_mismatch(self):
        native = [Call(100, "NtClose", "c0000008")]
        guest = [Call(1, "NtClose", "00000000")]
        report = self.compare(native, guest, guest_exit=1)
        self.assertEqual(report["observations"]["exit_code"]["verdict"], "instrumentation_difference")
        self.assertEqual(report["outcome"], "inconclusive")

    @staticmethod
    def compare(native, guest, second_native=None, guest_exit=0):
        baseline_effect = {"exit_code": 0}
        guest_effect = {"exit_code": guest_exit}
        repeat = native if second_native is None else second_native
        return compare(
            [(Trace(100, [], calls, [], False), baseline_effect) for calls in (native, repeat)],
            [(Trace(1, [], guest, [], False), guest_effect)] * 2,
            [baseline_effect] * 2,
            {2: "NtClose"},
            {"NtClose"},
            set(),
        )


if __name__ == "__main__":
    unittest.main()
