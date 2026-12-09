"""Unit tests for QNX 8.0 slog2info parser and .kev trace correlation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from qnx_pulse.kev_analyzer import analyze_kev_file, generate_demo_kev_fixtures
from qnx_pulse.slog2_analyzer import analyze_slog2_file


class TestSlog2Analyzer(unittest.TestCase):
    def test_slog2_parsing_and_kev_correlation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            kev_p = Path(td) / "capture.kev"
            slog_p = Path(td) / "slog2info.log"
            generate_demo_kev_fixtures(kev_p, None, slog_p)

            kev_res = analyze_kev_file(kev_p).to_dict()
            slog_res = analyze_slog2_file(slog_p, kev_analysis=kev_res)

            self.assertEqual(slog_res.parsed_errors, 0)
            self.assertEqual(slog_res.total_entries, 14)
            self.assertGreaterEqual(slog_res.severity_counts.get("SLOG2_ERROR", 0), 3)
            self.assertGreaterEqual(slog_res.severity_counts.get("SLOG2_CRITICAL", 0), 1)

            # Should detect 2 error burst windows aligned with the 2 PI events
            self.assertEqual(len(slog_res.burst_windows), 2)
            self.assertGreaterEqual(len(slog_res.correlations), 4)
            corr_types = {c.correlated_event_type for c in slog_res.correlations}
            self.assertIn("PRIORITY_INVERSION", corr_types)


if __name__ == "__main__":
    unittest.main()
