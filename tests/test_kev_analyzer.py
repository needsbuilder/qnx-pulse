"""Unit tests for QNX 8.0 binary .kev and traceprinter text analyzer."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from qnx_pulse.kev_analyzer import (
    NTO_TRACE_COMM,
    COMM_SMSG,
    analyze_kev_file,
    decode_trace_header,
    encode_trace_header,
    generate_demo_kev_fixtures,
)


class TestKevAnalyzer(unittest.TestCase):
    def test_header_bitfield_roundtrip(self) -> None:
        word = encode_trace_header(NTO_TRACE_COMM, COMM_SMSG, cpu=3)
        stype, cpu, ev_cls, ev_id = decode_trace_header(word)
        self.assertEqual(stype, 1)
        self.assertEqual(cpu, 3)
        self.assertEqual(ev_cls, NTO_TRACE_COMM)
        self.assertEqual(ev_id, COMM_SMSG)

    def test_binary_kev_and_traceprinter_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            kev_p = Path(td) / "capture.kev"
            txt_p = Path(td) / "capture.txt"
            slog_p = Path(td) / "slog2.log"
            generate_demo_kev_fixtures(kev_p, txt_p, slog_p)

            res_bin = analyze_kev_file(kev_p)
            res_txt = analyze_kev_file(txt_p)

            self.assertEqual(res_bin.format_detected, "binary_kev")
            self.assertEqual(res_txt.format_detected, "traceprinter_text")
            self.assertEqual(res_bin.header.get("TRACE_SYSNAME"), "QNX")
            self.assertEqual(res_bin.header.get("TRACE_SYS_RELEASE"), "8.0.0")
            self.assertEqual(res_bin.header.get("TRACE_MACHINE"), "aarch64le")

            # Both formats must yield identical event count and priority inversions
            self.assertEqual(res_bin.total_events, res_txt.total_events)
            self.assertEqual(len(res_bin.priority_inversions), 2)
            self.assertEqual(len(res_txt.priority_inversions), 2)

            pi1 = res_bin.priority_inversions[0]
            self.assertEqual(pi1.high_prio, 45)
            self.assertEqual(pi1.medium_prio, 28)
            self.assertEqual(pi1.low_prio, 14)
            self.assertGreater(pi1.duration_us, 2500.0)
            self.assertEqual(pi1.severity, "CRITICAL")

            # Channel 1 should have 24 samples and 2 latency spikes (> 1000 us)
            ch1 = next(c for c in res_bin.channel_stats if c.channel_id == 1)
            self.assertEqual(ch1.sample_count, 24)
            self.assertEqual(ch1.spike_count, 2)
            self.assertGreater(ch1.max_us, 1100.0)
            self.assertLess(ch1.p50_us, 100.0)

            # Periodic 5ms deadline report should detect 2 missed deadlines
            self.assertEqual(len(res_bin.deadline_reports), 1)
            self.assertEqual(res_bin.deadline_reports[0].missed_deadlines, 2)


if __name__ == "__main__":
    unittest.main()
