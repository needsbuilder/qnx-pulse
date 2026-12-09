"""Unit tests for HTML dashboard rendering and CLI end-to-end commands."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from qnx_pulse.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestDashboardAndCLI(unittest.TestCase):
    def test_end_to_end_cli_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            rc = cli_main(["demo-fixtures", "--out-dir", str(td_p)])
            self.assertEqual(rc, 0)
            kev_p = td_p / "qnx8_sensor_capture.kev"
            slog_p = td_p / "slog2info.log"
            self.assertTrue(kev_p.is_file())
            self.assertTrue(slog_p.is_file())

            # Analyze .kev to JSON
            kev_json = td_p / "kev.json"
            self.assertEqual(
                cli_main(["analyze-kev", str(kev_p), "--format", "json", "--out", str(kev_json)]),
                0,
            )
            kev_obj = json.loads(kev_json.read_text(encoding="utf-8"))
            self.assertEqual(len(kev_obj["priority_inversions"]), 2)

            # Analyze slog2 with kev correlation
            slog_json = td_p / "slog.json"
            self.assertEqual(
                cli_main(
                    [
                        "analyze-slog2",
                        str(slog_p),
                        "--kev",
                        str(kev_p),
                        "--format",
                        "json",
                        "--out",
                        str(slog_json),
                    ]
                ),
                0,
            )
            slog_obj = json.loads(slog_json.read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(slog_obj["correlations"]), 4)

            # Lint hardened buildfile (exit 0) and bad buildfile (exit 2)
            hardened = REPO_ROOT / "target/qnx8_sensor_hub/images/qnx8-qemu-aarch64.build"
            bad = REPO_ROOT / "target/qnx8_sensor_hub/images/bad_example.build"
            sarif_p = td_p / "bad.sarif"
            self.assertEqual(cli_main(["lint-ifs", str(hardened)]), 0)
            self.assertEqual(
                cli_main(["lint-ifs", str(bad), "--format", "sarif", "--out", str(sarif_p)]),
                2,
            )
            self.assertTrue(sarif_p.is_file())

            # Render interactive HTML report
            rep_p = td_p / "report.html"
            self.assertEqual(
                cli_main(
                    [
                        "report",
                        "--kev",
                        str(kev_p),
                        "--slog2",
                        str(slog_p),
                        "--ifs",
                        str(hardened),
                        "--out",
                        str(rep_p),
                    ]
                ),
                0,
            )
            html_txt = rep_p.read_text(encoding="utf-8")
            self.assertIn("QNX Pulse 8.0 Telemetry Report", html_txt)
            self.assertIn("Priority Inversion Inspector", html_txt)
            self.assertIn("PTHREAD_PRIO_INHERIT", html_txt)
            self.assertIn("<svg viewBox=", html_txt)
            # Ensure zero external CDN dependencies
            self.assertNotIn("https://cdn", html_txt)
            self.assertNotIn("http://cdn", html_txt)


if __name__ == "__main__":
    unittest.main()
