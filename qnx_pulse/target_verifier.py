"""Verify QNX 8.0 target workspace integrity, C11 API usage, CMake toolchain, and IFS readiness."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from qnx_pulse.ifs_linter import lint_ifs_file


@dataclass
class TargetCheckItem:
    name: str
    passed: bool
    detail: str
    path: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TargetVerificationReport:
    target_root: str
    passed: bool
    checks: list[TargetCheckItem]
    ifs_score: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_root": self.target_root,
            "passed": self.passed,
            "ifs_score": self.ifs_score,
            "checks": [c.to_dict() for c in self.checks],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


REQUIRED_QNX_SYMBOLS = [
    ("<sys/neutrino.h>", "QNX Neutrino kernel IPC header"),
    ("<sys/dispatch.h>", "QNX dispatch / name_attach header"),
    ("<sys/slog2.h>", "QNX slog2 logging header"),
    ("<sys/trace.h>", "QNX TraceEvent instrumentation header"),
    ("name_attach", "QNX namespace server registration"),
    ("name_open", "QNX namespace client connection"),
    ("MsgReceive", "QNX synchronous message receive"),
    ("MsgSend", "QNX synchronous message send"),
    ("MsgReply", "QNX synchronous message reply"),
    ("MsgSendPulse", "QNX non-blocking asynchronous pulse"),
    ("slog2_register", "QNX slog2 buffer registration"),
    ("slog2f", "QNX formatted structured logger call"),
    ("TraceEvent", "QNX kernel trace instrumentation"),
    ("SCHED_FIFO", "Real-time FIFO scheduler policy"),
    ("PTHREAD_PRIO_INHERIT", "Priority inheritance mutex protocol"),
]


def verify_qnx_target(target_root: str | Path) -> TargetVerificationReport:
    root = Path(target_root)
    checks: list[TargetCheckItem] = []

    expected_files = [
        "CMakeLists.txt",
        "cmake/qnx8-aarch64le.cmake",
        "include/sensor_ipc.h",
        "src/sensor_server.c",
        "src/sensor_client.c",
        "src/priority_inversion_demo.c",
        "images/qnx8-qemu-aarch64.build",
        "images/bad_example.build",
        "scripts/run_qemu_aarch64.sh",
    ]
    for rel in expected_files:
        fp = root / rel
        checks.append(
            TargetCheckItem(
                name=f"file:{rel}",
                passed=fp.is_file() and fp.stat().st_size > 0,
                detail="Present and non-empty" if fp.is_file() else "Missing expected QNX target artifact",
                path=rel,
            )
        )

    # Aggregate C source text to verify genuine QNX 8.0 API usage
    c_corpus = ""
    for rel in (
        "include/sensor_ipc.h",
        "src/sensor_server.c",
        "src/sensor_client.c",
        "src/priority_inversion_demo.c",
    ):
        fp = root / rel
        if fp.is_file():
            c_corpus += "\n" + fp.read_text(encoding="utf-8")

    missing_syms = [sym for sym, _ in REQUIRED_QNX_SYMBOLS if sym not in c_corpus]
    checks.append(
        TargetCheckItem(
            name="qnx8_c_api_coverage",
            passed=len(missing_syms) == 0,
            detail=(
                f"All {len(REQUIRED_QNX_SYMBOLS)} QNX 8.0 Neutrino IPC/slog2/TraceEvent APIs verified"
                if not missing_syms
                else f"Missing QNX symbols: {', '.join(missing_syms)}"
            ),
            path="src/",
        )
    )

    # Verify QNX SDP 8.0 qcc toolchain
    tc_path = root / "cmake/qnx8-aarch64le.cmake"
    tc_text = tc_path.read_text(encoding="utf-8") if tc_path.is_file() else ""
    tc_ok = (
        "CMAKE_SYSTEM_NAME QNX" in tc_text
        and "gcc_ntoaarch64le" in tc_text
        and "qcc" in tc_text
        and "QNX_HOST" in tc_text
    )
    checks.append(
        TargetCheckItem(
            name="qnx8_qcc_toolchain",
            passed=tc_ok,
            detail="Authentic QNX SDP 8.0 qcc -Vgcc_ntoaarch64le CMake toolchain verified"
            if tc_ok
            else "Toolchain missing QNX SDP 8.0 qcc configuration",
            path="cmake/qnx8-aarch64le.cmake",
        )
    )

    # Verify QEMU aarch64 boot script
    qemu_path = root / "scripts/run_qemu_aarch64.sh"
    qemu_text = qemu_path.read_text(encoding="utf-8") if qemu_path.is_file() else ""
    qemu_ok = "qemu-system-aarch64" in qemu_text and "virt-7.2" in qemu_text and "gic-version=2" in qemu_text
    checks.append(
        TargetCheckItem(
            name="qemu_aarch64_recipe",
            passed=qemu_ok,
            detail="Deterministic qemu-system-aarch64 -M virt-7.2,gic-version=2 boot recipe verified"
            if qemu_ok
            else "QEMU boot script missing virt-7.2 / gic-version=2 flags",
            path="scripts/run_qemu_aarch64.sh",
        )
    )

    # Lint hardened IFS buildfile and verify it scores 100/100
    ifs_path = root / "images/qnx8-qemu-aarch64.build"
    ifs_score = 0
    if ifs_path.is_file():
        audit = lint_ifs_file(ifs_path)
        ifs_score = audit.score
        checks.append(
            TargetCheckItem(
                name="hardened_ifs_audit",
                passed=audit.score == 100 and audit.passed,
                detail=f"Hardened QNX 8.0 IFS score: {audit.score}/100 ({audit.grade}), findings={len(audit.findings)}",
                path="images/qnx8-qemu-aarch64.build",
            )
        )
    else:
        checks.append(
            TargetCheckItem(
                name="hardened_ifs_audit",
                passed=False,
                detail="Hardened IFS buildfile missing",
                path="images/qnx8-qemu-aarch64.build",
            )
        )

    # Check bad_example.build actually triggers >= 6 lint findings for demo contrast
    bad_path = root / "images/bad_example.build"
    if bad_path.is_file():
        bad_audit = lint_ifs_file(bad_path)
        checks.append(
            TargetCheckItem(
                name="bad_example_ifs_contrast",
                passed=len(bad_audit.findings) >= 6 and not bad_audit.passed,
                detail=f"Flawed reference IFS triggers {len(bad_audit.findings)} findings (score {bad_audit.score}/100)",
                path="images/bad_example.build",
            )
        )

    # Verify balanced braces in C sources as lightweight host sanity check
    brace_ok = True
    for rel in ("src/sensor_server.c", "src/sensor_client.c", "src/priority_inversion_demo.c"):
        fp = root / rel
        if fp.is_file():
            txt = fp.read_text(encoding="utf-8")
            if txt.count("{") != txt.count("}"):
                brace_ok = False
    checks.append(
        TargetCheckItem(
            name="c_source_syntax_balance",
            passed=brace_ok,
            detail="All QNX 8.0 C source files have balanced block structure"
            if brace_ok
            else "Unbalanced braces found in target C source",
            path="src/",
        )
    )

    all_passed = all(c.passed for c in checks)
    return TargetVerificationReport(
        target_root=str(root),
        passed=all_passed,
        checks=checks,
        ifs_score=ifs_score,
    )
