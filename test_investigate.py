import unittest

from investigate import Tools, investigate


class InvestigationTests(unittest.TestCase):
    def test_log_evidence_groups_and_hypotheses_reference_line_numbers(self):
        log = (
            b"[Sun Jan 01 11:00:00 2023] [error] upstream connection timeout 192.0.2.1\n"
            b"malformed\n"
            b"[Sun Jan 01 10:00:00 2023] [error] upstream connection timeout 192.0.2.5\n"
            b"[Sun Jan 01 12:00:00 2023] [notice] heartbeat\n"
        )
        report = investigate(log, "fixture")
        self.assertEqual(report["skipped"], 1)
        self.assertEqual(report["error_groups"][0]["count"], 2)
        self.assertEqual(report["error_groups"][0]["evidence_lines"], [3, 1])
        self.assertEqual(report["hypotheses"][0]["hypothesis"], "upstream availability")
        self.assertNotIn("192.0.2.", repr(report))
        self.assertEqual(len(report["tool_trace"]), 2)

    def test_tool_registry_is_closed(self):
        with self.assertRaisesRegex(ValueError, "not available"):
            Tools([]).call("evidence", "arbitrary")

    def test_spike_only_for_above_robust_threshold(self):
        log = bytearray()
        for hour in range(4):
            count = 8 if hour == 3 else 1
            for _ in range(count):
                log.extend(f"[Sun Jan 01 0{hour}:00:00 2023] [error] timeout\n".encode())
        timeline = investigate(bytes(log), "fixture")["timeline"]
        self.assertEqual([row["spike"] for row in timeline], [False, False, False, True])
