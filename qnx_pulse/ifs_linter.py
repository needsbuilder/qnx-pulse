"""QNX 8.0 mkifs (.build) static security, determinism, and observability linter.

Parses QNX 8.0 Image Filesystem (IFS) buildfiles including [virtual=...],
[+script], [uid= gid= perms=], [search=...], [type=link], inline startup
scripts, and file list sections. Emits structured JSON, SARIF 2.1.0, and
Markdown audit reports.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_WEIGHTS = {
    "error": 18,
    "warning": 9,
    "info": 3,
}

SARIF_LEVELS = {
    "error": "error",
    "warning": "warning",
    "info": "note",
}


@dataclass
class IFSFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    line: int
    snippet: str
    remediation: str
    category: str = "determinism"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IFSParsedModel:
    source_path: str
    virtual_arch: str | None = None
    virtual_format: str | None = None
    search_paths: list[str] = field(default_factory=list)
    boot_lines: list[tuple[int, str]] = field(default_factory=list)
    script_lines: list[tuple[int, str]] = field(default_factory=list)
    file_entries: list[dict[str, Any]] = field(default_factory=list)
    symlinks: list[tuple[int, str]] = field(default_factory=list)
    attr_directives: list[tuple[int, str, dict[str, str]]] = field(default_factory=list)
    has_procnto_instr: bool = False
    has_procnto_plain: bool = False
    has_slogger2: bool = False
    has_tracelogger: bool = False
    has_io_sock: bool = False
    has_legacy_io_pkt: bool = False
    has_secpol: bool = False
    env_vars: dict[str, tuple[int, str]] = field(default_factory=dict)


@dataclass
class IFSAuditResult:
    source_path: str
    score: int
    grade: str
    passed: bool
    summary: dict[str, Any]
    findings: list[IFSFinding]
    model_stats: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "score": self.score,
            "grade": self.grade,
            "passed": self.passed,
            "summary": self.summary,
            "model_stats": self.model_stats,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_sarif(self) -> dict[str, Any]:
        rules_seen: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for finding in self.findings:
            if finding.rule_id not in rules_seen:
                rules_seen[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": "".join(w.capitalize() for w in re.split(r"[^a-zA-Z0-9]+", finding.title) if w),
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.remediation},
                    "defaultConfiguration": {"level": SARIF_LEVELS.get(finding.severity, "warning")},
                    "properties": {"category": finding.category, "tags": ["qnx8", "mkifs", finding.category]},
                }
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": SARIF_LEVELS.get(finding.severity, "warning"),
                    "message": {"text": f"{finding.message} Remediation: {finding.remediation}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": Path(self.source_path).name},
                                "region": {
                                    "startLine": max(1, finding.line),
                                    "snippet": {"text": finding.snippet},
                                },
                            }
                        }
                    ],
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "qnx-pulse-ifs-linter",
                            "version": "0.1.0",
                            "informationUri": "https://github.com/needsbuilder/qnx-pulse",
                            "rules": list(rules_seen.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }

    def to_markdown(self) -> str:
        lines = [
            f"# QNX 8.0 IFS Buildfile Audit: `{Path(self.source_path).name}`",
            "",
            f"- **Score**: **{self.score}/100** (Grade `{self.grade}`)",
            f"- **Errors**: {self.summary['error']} | **Warnings**: {self.summary['warning']} | **Info**: {self.summary['info']}",
            f"- **Target Architecture**: `{self.model_stats.get('virtual_arch') or 'unspecified'}`",
            f"- **Instrumented Kernel (`procnto-smp-instr`)**: {'Yes' if self.model_stats.get('has_procnto_instr') else 'No'}",
            "",
        ]
        if not self.findings:
            lines.append("All QNX 8.0 security, determinism, and observability checks passed with zero findings.")
            return "\n".join(lines) + "\n"

        lines.extend(
            [
                "| Rule | Severity | Line | Finding | Remediation |",
                "| :--- | :--- | ---: | :--- | :--- |",
            ]
        )
        for f in self.findings:
            lines.append(
                f"| `{f.rule_id}` | {f.severity.upper()} | {f.line} | **{f.title}**: {f.message} | {f.remediation} |"
            )
        return "\n".join(lines) + "\n"


ATTR_BLOCK_RE = re.compile(r"^\s*\[([^\]]+)\]\s*(.*)$")
VIRTUAL_RE = re.compile(r"virtual\s*=\s*([a-zA-Z0-9_]+)(?:,([a-zA-Z0-9_]+))?")
KV_ATTR_RE = re.compile(r"([+\-]?[a-zA-Z0-9_]+)(?:=([^\s\]]+))?")
ENV_ASSIGN_RE = re.compile(r"^(?:export\s+)?(PATH|LD_LIBRARY_PATH|SYSNAME|QNX_TARGET|SLOG2_BUFFER_SIZE)=(.+)$")


def _strip_comment(raw_line: str) -> str:
    # Keep quoted strings intact while stripping '#' comments
    in_quote: str | None = None
    for idx, ch in enumerate(raw_line):
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
        elif ch == "#" and in_quote is None:
            return raw_line[:idx].strip()
    return raw_line.strip()


def _parse_attr_pairs(attr_body: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for match in KV_ATTR_RE.finditer(attr_body):
        key = match.group(1)
        val = match.group(2) if match.group(2) is not None else "true"
        attrs[key] = val
    return attrs


def parse_ifs_buildfile(text: str, source_path: str = "<memory>.build") -> IFSParsedModel:
    model = IFSParsedModel(source_path=source_path)
    lines = text.splitlines()

    in_boot = False
    in_script = False
    current_attrs: dict[str, str] = {"uid": "0", "gid": "0", "perms": "0755"}

    for lineno, raw_line in enumerate(lines, start=1):
        line = _strip_comment(raw_line)
        if not line:
            continue

        if in_boot:
            if line == "}" or line.endswith("}"):
                inner = line[:-1].strip()
                if inner:
                    model.boot_lines.append((lineno, inner))
                in_boot = False
            else:
                model.boot_lines.append((lineno, line))
            if "procnto-smp-instr" in line:
                model.has_procnto_instr = True
            elif "procnto-smp" in line or "procnto-v8" in line:
                model.has_procnto_plain = True
            continue

        if in_script:
            if line == "}" or line.endswith("}"):
                inner = line[:-1].strip()
                if inner:
                    model.script_lines.append((lineno, inner))
                in_script = False
            else:
                model.script_lines.append((lineno, line))
                env_m = ENV_ASSIGN_RE.match(line)
                if env_m:
                    model.env_vars[env_m.group(1)] = (lineno, env_m.group(2))
                if re.search(r"\bslogger2\b", line):
                    model.has_slogger2 = True
                if re.search(r"\btracelogger\b", line):
                    model.has_tracelogger = True
                if re.search(r"\bio-sock\b", line):
                    model.has_io_sock = True
                if re.search(r"\bio-pkt(?:-v\d+(?:-hc)?)?\b", line):
                    model.has_legacy_io_pkt = True
                if re.search(r"\bsecpol(?:push|generate)?\b", line):
                    model.has_secpol = True
            continue

        attr_match = ATTR_BLOCK_RE.match(line)
        if attr_match:
            attr_body = attr_match.group(1).strip()
            rest = attr_match.group(2).strip()
            pairs = _parse_attr_pairs(attr_body)
            model.attr_directives.append((lineno, attr_body, pairs))

            v_match = VIRTUAL_RE.search(attr_body)
            if v_match:
                model.virtual_arch = v_match.group(1)
                model.virtual_format = v_match.group(2)

            if "search" in pairs:
                for p in pairs["search"].split(":"):
                    if p:
                        model.search_paths.append(p)

            if "uid" in pairs:
                current_attrs["uid"] = pairs["uid"]
            if "gid" in pairs:
                current_attrs["gid"] = pairs["gid"]
            if "perms" in pairs:
                current_attrs["perms"] = pairs["perms"]
            if "+script" in pairs:
                if "{" in rest:
                    in_script = True
                continue
            if (rest.startswith("boot") or rest.startswith(".bootstrap")) and "{" in rest:
                in_boot = True
                continue
            if pairs.get("type") == "link" and rest:
                model.symlinks.append((lineno, rest))
                continue
            if rest:
                entry = {
                    "line": lineno,
                    "entry": rest,
                    "attrs": dict(current_attrs, **pairs),
                }
                model.file_entries.append(entry)
                _scan_file_entry(model, rest)
            continue

        if re.match(r"^(?:boot|\.bootstrap)\s*=\s*\{", line):
            in_boot = True
            continue
        if re.match(r"^[a-zA-Z0-9_.\-/]+startup-script\s*=\s*\{", line) or re.match(
            r"^startup-script\s*=\s*\{", line
        ):
            in_script = True
            continue

        entry = {
            "line": lineno,
            "entry": line,
            "attrs": dict(current_attrs),
        }
        model.file_entries.append(entry)
        _scan_file_entry(model, line)

    return model


def _scan_file_entry(model: IFSParsedModel, entry: str) -> None:
    if "procnto-smp-instr" in entry:
        model.has_procnto_instr = True
    elif re.search(r"\bprocnto-smp\b", entry):
        model.has_procnto_plain = True
    if re.search(r"\bslogger2\b", entry):
        model.has_slogger2 = True
    if re.search(r"\btracelogger\b", entry):
        model.has_tracelogger = True
    if re.search(r"\bio-sock\b", entry):
        model.has_io_sock = True
    if re.search(r"\bio-pkt(?:-v\d+(?:-hc)?)?\b", entry):
        model.has_legacy_io_pkt = True
    if "secpol" in entry:
        model.has_secpol = True


def lint_ifs_text(text: str, source_path: str = "<memory>.build", require_instrumented: bool = True) -> IFSAuditResult:
    """Run all QNX 8.0 mkifs security, determinism, and observability lint rules."""
    model = parse_ifs_buildfile(text, source_path=source_path)
    findings: list[IFSFinding] = []

    # QNX-IFS-001: Instrumented kernel for tracing observability
    if require_instrumented and not model.has_procnto_instr:
        boot_line = model.boot_lines[0][0] if model.boot_lines else 1
        boot_snip = model.boot_lines[0][1] if model.boot_lines else "[virtual=...]"
        findings.append(
            IFSFinding(
                rule_id="QNX-IFS-001",
                severity="warning",
                title="Non-instrumented microkernel configured",
                message=(
                    "Buildfile does not boot procnto-smp-instr; kernel tracelogger .kev captures "
                    "and TraceEvent IPC latency profiling will be unavailable on target."
                ),
                line=boot_line,
                snippet=boot_snip,
                remediation="Use PATH=/proc/boot procnto-smp-instr in the boot block for instrumentation builds.",
                category="observability",
            )
        )

    # QNX-IFS-002: World-writable or overly permissive permissions (perms=0777 or 777 or a+w)
    for lineno, attr_body, pairs in model.attr_directives:
        perms = pairs.get("perms", "")
        if perms in {"0777", "777", "0666", "666"} or "a+w" in perms or "o+w" in perms:
            findings.append(
                IFSFinding(
                    rule_id="QNX-IFS-002",
                    severity="error",
                    title="World-writable IFS permissions detected",
                    message=f"Directive [{attr_body}] grants world-writable permissions ({perms}) inside the boot image.",
                    line=lineno,
                    snippet=f"[{attr_body}]",
                    remediation="Restrict executable binaries to perms=0555 and data files to perms=0444 or 0640.",
                    category="security",
                )
            )

    # QNX-IFS-003: SUID/SGID bit set in IFS perms (e.g., 4755, 6755, +s)
    for lineno, attr_body, pairs in model.attr_directives:
        perms = pairs.get("perms", "")
        if re.match(r"^[246][0-7]{3}$", perms) or "+s" in perms:
            findings.append(
                IFSFinding(
                    rule_id="QNX-IFS-003",
                    severity="error",
                    title="Setuid or setgid bit enabled in IFS image",
                    message=f"Directive [{attr_body}] enables elevated SUID/SGID mode ({perms}) on image artifacts.",
                    line=lineno,
                    snippet=f"[{attr_body}]",
                    remediation="Drop SUID/SGID bits and grant least-privilege QNX procmgr abilities or secpol types instead.",
                    category="security",
                )
            )

    # QNX-IFS-004: slogger2 must start before drivers and application servers
    slogger_line: int | None = None
    first_driver_or_app: tuple[int, str] | None = None
    driver_re = re.compile(r"^(?:on\s+.*?\s+)?(?:devc-|devb-|io-sock|io-pkt|sensor_|qnx_pulse|sshd|qconn)")
    for lineno, stmt in model.script_lines:
        if re.search(r"\bslogger2\b", stmt) and slogger_line is None:
            slogger_line = lineno
        elif driver_re.search(stmt) and first_driver_or_app is None:
            first_driver_or_app = (lineno, stmt)

    if slogger_line is None:
        ref_line = model.script_lines[0][0] if model.script_lines else 1
        findings.append(
            IFSFinding(
                rule_id="QNX-IFS-004",
                severity="error",
                title="Missing slogger2 startup in boot script",
                message="Startup script never launches slogger2; early driver and service slog2f calls will be dropped.",
                line=ref_line,
                snippet=model.script_lines[0][1] if model.script_lines else "startup-script",
                remediation="Start slogger2 early in [+script] followed by 'waitfor /dev/slog2 4'.",
                category="observability",
            )
        )
    elif first_driver_or_app is not None and first_driver_or_app[0] < slogger_line:
        findings.append(
            IFSFinding(
                rule_id="QNX-IFS-004",
                severity="warning",
                title="Driver or service started before slogger2",
                message=(
                    f"Command '{first_driver_or_app[1]}' at line {first_driver_or_app[0]} starts before "
                    f"slogger2 (line {slogger_line}), risking lost boot diagnostics."
                ),
                line=first_driver_or_app[0],
                snippet=first_driver_or_app[1],
                remediation="Launch slogger2 and 'waitfor /dev/slog2' before starting resource managers or servers.",
                category="observability",
            )
        )

    # QNX-IFS-005: Missing waitfor synchronization after background resource manager launch
    waitfor_targets = [stmt for _, stmt in model.script_lines if stmt.startswith("waitfor ")]
    for idx, (lineno, stmt) in enumerate(model.script_lines):
        if re.search(r"\b(slogger2|devc-ser\w+|io-sock|sensor_server)\b", stmt):
            # Look ahead up to 3 lines for waitfor
            lookahead = [s for _, s in model.script_lines[idx + 1 : idx + 4]]
            has_nearby_wait = any(s.startswith("waitfor ") for s in lookahead)
            if not has_nearby_wait:
                findings.append(
                    IFSFinding(
                        rule_id="QNX-IFS-005",
                        severity="warning",
                        title="Missing waitfor synchronization after daemon launch",
                        message=(
                            f"Daemon launch '{stmt}' is not followed by a waitfor check, "
                            "creating boot-time race conditions for dependent clients."
                        ),
                        line=lineno,
                        snippet=stmt,
                        remediation="Add 'waitfor /dev/<service> 4' immediately after launching asynchronous resource managers.",
                        category="determinism",
                    )
                )

    # QNX-IFS-006: Missing explicit PATH and LD_LIBRARY_PATH in [+script]
    missing_env = [var for var in ("PATH", "LD_LIBRARY_PATH") if var not in model.env_vars]
    if missing_env:
        ref_line = model.script_lines[0][0] if model.script_lines else 1
        findings.append(
            IFSFinding(
                rule_id="QNX-IFS-006",
                severity="warning",
                title="Missing deterministic environment variables",
                message=f"Startup script does not explicitly export {', '.join(missing_env)}.",
                line=ref_line,
                snippet=model.script_lines[0][1] if model.script_lines else "startup-script",
                remediation="Define PATH=/proc/boot:/bin:/usr/bin and LD_LIBRARY_PATH=/proc/boot:/lib:/usr/lib at top of [+script].",
                category="determinism",
            )
        )

    # QNX-IFS-007: Unprivileged application servers running as root (uid=0) without 'on -u'
    app_re = re.compile(r"\b(sensor_server|sensor_client|priority_inversion_demo|qnx_pulse_\w+|app_\w+)\b")
    for lineno, stmt in model.script_lines:
        if app_re.search(stmt) and not re.search(r"\bon\s+[^#]*-u\s+[1-9]\d*", stmt):
            findings.append(
                IFSFinding(
                    rule_id="QNX-IFS-007",
                    severity="error",
                    title="Application service launched as root (uid=0)",
                    message=(
                        f"Application command '{stmt}' runs without dropping privileges via 'on -u <uid>:<gid>'."
                    ),
                    line=lineno,
                    snippet=stmt,
                    remediation="Launch non-kernel services with 'on -u 1000:1000 <binary>' and least-privilege QNX abilities.",
                    category="security",
                )
            )

    # QNX-IFS-008: Legacy QNX 7.1 io-pkt used in QNX 8.0 buildfile
    if model.has_legacy_io_pkt:
        bad_line = 1
        bad_snip = "io-pkt"
        for lineno, stmt in model.script_lines:
            if "io-pkt" in stmt:
                bad_line, bad_snip = lineno, stmt
                break
        if bad_snip == "io-pkt":
            for entry in model.file_entries:
                if "io-pkt" in entry["entry"]:
                    bad_line, bad_snip = entry["line"], entry["entry"]
                    break
        findings.append(
            IFSFinding(
                rule_id="QNX-IFS-008",
                severity="error",
                title="Deprecated io-pkt networking stack referenced on QNX 8.0",
                message="QNX SDP 8.0 replaced legacy io-pkt with the FreeBSD-based io-sock networking stack.",
                line=bad_line,
                snippet=bad_snip,
                remediation="Migrate networking driver and startup command from io-pkt-v6-hc to io-sock.",
                category="qnx8-compat",
            )
        )

    # QNX-IFS-009: Unsecured qconn or telnetd remote shell in IFS
    for lineno, stmt in model.script_lines:
        if re.search(r"\b(qconn|telnetd|inetd)\b", stmt):
            findings.append(
                IFSFinding(
                    rule_id="QNX-IFS-009",
                    severity="error",
                    title="Unauthenticated remote debug daemon enabled",
                    message=f"Startup script enables '{stmt}', exposing unauthenticated root execution on the network.",
                    line=lineno,
                    snippet=stmt,
                    remediation="Remove qconn/telnetd from production or shared images; use SSH with key auth or offline .kev capture.",
                    category="security",
                )
            )

    # QNX-IFS-010: Missing [virtual=arch,format] header
    if not model.virtual_arch:
        findings.append(
            IFSFinding(
                rule_id="QNX-IFS-010",
                severity="error",
                title="Missing [virtual=arch,format] boot attribute",
                message="Buildfile does not declare target architecture and image format (e.g., [virtual=aarch64le,raw]).",
                line=1,
                snippet=text.splitlines()[0] if text.splitlines() else "",
                remediation="Declare [virtual=aarch64le,raw] or [virtual=x86_64,bios] before the boot = { ... } section.",
                category="determinism",
            )
        )

    # QNX-IFS-011: Missing [search=...] deterministic host binary lookup
    if not model.search_paths:
        findings.append(
            IFSFinding(
                rule_id="QNX-IFS-011",
                severity="info",
                title="Missing explicit [search=...] directive",
                message="Buildfile relies on ambient host MKIFS_PATH rather than declaring explicit target search paths.",
                line=1,
                snippet="[search=...]",
                remediation="Add [search=${QNX_TARGET}/aarch64le/boot/sys:${QNX_TARGET}/aarch64le/bin:${QNX_TARGET}/aarch64le/sbin] for reproducible builds.",
                category="determinism",
            )
        )

    # QNX-IFS-012: Unconstrained tracelogger (missing -n / -M / -f bounds)
    for lineno, stmt in model.script_lines:
        if re.search(r"\btracelogger\b", stmt):
            if not re.search(r"-(n|s|M)\s*\d+", stmt):
                findings.append(
                    IFSFinding(
                        rule_id="QNX-IFS-012",
                        severity="warning",
                        title="Unbounded tracelogger ring buffer or duration",
                        message=f"tracelogger command '{stmt}' lacks explicit buffer/duration bounds (-n, -s, or -M).",
                        line=lineno,
                        snippet=stmt,
                        remediation="Bound tracelogger with e.g. 'tracelogger -s 10 -n 64 -f /tmp/capture.kev' to prevent RAM exhaustion.",
                        category="determinism",
                    )
                )

    summary = {"error": 0, "warning": 0, "info": 0}
    penalty = 0
    for f in findings:
        summary[f.severity] = summary.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHTS.get(f.severity, 5)

    score = max(0, 100 - penalty)
    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    model_stats = {
        "virtual_arch": model.virtual_arch,
        "virtual_format": model.virtual_format,
        "boot_entries": len(model.boot_lines),
        "script_statements": len(model.script_lines),
        "file_entries": len(model.file_entries),
        "symlinks": len(model.symlinks),
        "waitfor_checks": len(waitfor_targets),
        "has_procnto_instr": model.has_procnto_instr,
        "has_slogger2": model.has_slogger2,
        "has_tracelogger": model.has_tracelogger,
        "has_io_sock": model.has_io_sock,
        "has_legacy_io_pkt": model.has_legacy_io_pkt,
    }

    return IFSAuditResult(
        source_path=source_path,
        score=score,
        grade=grade,
        passed=summary["error"] == 0 and score >= 80,
        summary=summary,
        findings=findings,
        model_stats=model_stats,
    )


def lint_ifs_file(path: str | Path, require_instrumented: bool = True) -> IFSAuditResult:
    p = Path(path)
    return lint_ifs_text(p.read_text(encoding="utf-8"), source_path=str(p), require_instrumented=require_instrumented)
