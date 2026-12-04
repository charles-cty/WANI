# SPDX-License-Identifier: Apache-2.0
import unittest

from run import Call, compare, guest_trace, native_trace


class DifferentialTraceTests(unittest.TestCase):
    def test_native_uses_timestamps_to_scope_cpu_buffers(self):
        raw = """ready
50 end 6
20 return 6 NtClose C0000008
10 begin 6
30 return 7 NtClose 00000000
60 return 7 NtClose 00000000
"""
        self.assertEqual(
            native_trace(raw),
            (6, [Call(6, "NtClose", "c0000008"), Call(7, "NtClose", "00000000")]),
        )
        with self.assertRaises(ValueError):
            native_trace("ready\n10 begin 6")

    def test_guest_extracts_records_from_binary_stderr(self):
        record = b"\x1eWANI-NT %08x %08x %08x!\n"
        raw = (record % (1, 0, 0) + b"\0message" + record % (2, 3, 0xC0000008)
               + b"\xff" + record % (1, 1, 0))
        self.assertEqual(
            guest_trace(raw, {3: "NtClose"}),
            (1, [Call(2, "NtClose", "c0000008")], b"\0message\xff"),
        )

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
            [(100, native, baseline_effect), (100, repeat, baseline_effect)],
            [(1, guest, guest_effect)] * 2,
            [baseline_effect] * 2,
            {2: "NtClose"},
            {"NtClose"},
            set(),
        )


if __name__ == "__main__":
    unittest.main()
