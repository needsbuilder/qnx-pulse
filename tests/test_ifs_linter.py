"""Unit tests for QNX 8.0 mkifs buildfile linter, JSON/SARIF/Markdown outputs."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from qnx_pulse.ifs_linter import lint_ifs_file, lint_ifs_text

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestIFSLinter(unittest.TestCase):
    def test_hardened_buildfile_scores_100(self) -> None:
        hardened = REPO_ROOT / "target/qnx8_sensor_hub/images/qnx8-qemu-aarch64.build"
        res = lint_ifs_file(hardened)
        self.assertEqual(res.score, 100, f"Unexpected findings: {[f.rule_id for f in res.findings]}")
        self.assertEqual(res.grade, "A+")
        self.assertTrue(res.passed)
        self.assertEqual(len(res.findings), 0)
        self.assertEqual(res.model_stats["virtual_arch"], "aarch64le")
        self.assertTrue(res.model_stats["has_procnto_instr"])
        self.assertTrue(res.model_stats["has_io_sock"])
        self.assertFalse(res.model_stats["has_legacy_io_pkt"])

    def test_bad_example_triggers_expected_rules(self) -> None:
        bad = REPO_ROOT / "target/qnx8_sensor_hub/images/bad_example.build"
        res = lint_ifs_file(bad)
        self.assertFalse(res.passed)
        self.assertLess(res.score, 40)
        rule_ids = {f.rule_id for f in res.findings}
        for expected in (
            "QNX-IFS-001",
            "QNX-IFS-002",
            "QNX-IFS-003",
            "QNX-IFS-004",
            "QNX-IFS-005",
            "QNX-IFS-006",
            "QNX-IFS-007",
            "QNX-IFS-008",
            "QNX-IFS-009",
            "QNX-IFS-010",
            "QNX-IFS-012",
        ):
            self.assertIn(expected, rule_ids, f"Expected rule {expected} in {sorted(rule_ids)}")

    def test_sarif_and_markdown_export(self) -> None:
        bad = REPO_ROOT / "target/qnx8_sensor_hub/images/bad_example.build"
        res = lint_ifs_file(bad)
        sarif = res.to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "qnx-pulse-ifs-linter")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 10)
        # Validate JSON roundtrip
        parsed = json.loads(res.to_json())
        self.assertEqual(parsed["score"], res.score)
        md = res.to_markdown()
        self.assertIn("QNX-IFS-008", md)
        self.assertIn("io-sock", md)

    def test_no_require_instrumented_flag(self) -> None:
        minimal = """
[virtual=aarch64le,raw]
[search=${QNX_TARGET}/aarch64le/bin]
boot = {
    startup-qemu-virt
    PATH=/proc/boot procnto-smp
}
[+script] startup-script = {
    PATH=/proc/boot:/bin
    LD_LIBRARY_PATH=/proc/boot:/lib
    slogger2
    waitfor /dev/slog2 4
}
"""
        res_strict = lint_ifs_text(minimal, require_instrumented=True)
        res_prod = lint_ifs_text(minimal, require_instrumented=False)
        self.assertIn("QNX-IFS-001", {f.rule_id for f in res_strict.findings})
        self.assertNotIn("QNX-IFS-001", {f.rule_id for f in res_prod.findings})
        self.assertEqual(res_prod.score, 100)


if __name__ == "__main__":
    unittest.main()
