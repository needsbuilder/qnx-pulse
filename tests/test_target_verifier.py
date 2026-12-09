"""Unit tests for QNX 8.0 target verification suite."""

from __future__ import annotations

import unittest
from pathlib import Path

from qnx_pulse.target_verifier import verify_qnx_target

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestTargetVerifier(unittest.TestCase):
    def test_verify_qnx8_sensor_hub_target(self) -> None:
        report = verify_qnx_target(REPO_ROOT / "target/qnx8_sensor_hub")
        failed = [c.name for c in report.checks if not c.passed]
        self.assertTrue(report.passed, f"Target verification checks failed: {failed}")
        self.assertEqual(report.ifs_score, 100)


if __name__ == "__main__":
    unittest.main()
