"""Command-line interface for QNX Pulse (QNX 8.0 host observability & IFS linter)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from qnx_pulse import __version__
from qnx_pulse.dashboard import render_dashboard_html, serve_report
from qnx_pulse.ifs_linter import lint_ifs_file
from qnx_pulse.kev_analyzer import analyze_kev_file, generate_demo_kev_fixtures
from qnx_pulse.slog2_analyzer import analyze_slog2_file
from qnx_pulse.target_verifier import verify_qnx_target


def _cmd_lint_ifs(args: argparse.Namespace) -> int:
    result = lint_ifs_file(args.buildfile, require_instrumented=not args.no_require_instr)

    if args.format == "json":
        output = result.to_json()
    elif args.format == "sarif":
        output = json.dumps(result.to_sarif(), indent=2)
    elif args.format == "markdown":
        output = result.to_markdown()
    else:
        lines = [
            f"QNX Pulse IFS Audit: {Path(result.source_path).name}",
            f"Score: {result.score}/100 (Grade {result.grade}) | Status: {'PASS' if result.passed else 'FAIL'}",
            f"Summary: {result.summary['error']} errors, {result.summary['warning']} warnings, {result.summary['info']} info",
            "-" * 78,
        ]
        if not result.findings:
            lines.append("PASS: All QNX 8.0 mkifs security, determinism, and observability checks passed.")
        else:
            for f in result.findings:
                lines.append(f"[{f.severity.upper():7s}] {f.rule_id} (line {f.line}): {f.title}")
                lines.append(f"          Detail: {f.message}")
                lines.append(f"          Fix   : {f.remediation}")
        output = "\n".join(lines) + "\n"

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(output, encoding="utf-8")
        print(f"Wrote {args.format} audit report to {out_p}")
    else:
        sys.stdout.write(output)

    return 0 if result.passed else 2


def _cmd_analyze_kev(args: argparse.Namespace) -> int:
    result = analyze_kev_file(args.tracefile)
    if args.format == "json":
        output = result.to_json()
    else:
        hdr = result.header
        lines = [
            f"QNX Pulse Kernel Trace Analysis: {Path(result.source_path).name}",
            f"Target : {hdr.get('TRACE_SYSNAME', 'QNX')} {hdr.get('TRACE_SYS_RELEASE', '8.0.0')} "
            f"({hdr.get('TRACE_MACHINE', 'aarch64le')}) | Format: {result.format_detected}",
            f"Capture: {result.total_events} events over {result.duration_us/1000:.2f} ms across {result.cpu_count} CPUs",
            "-" * 78,
            "IPC Channel Round-Trip Latency (MsgSend -> MsgReply):",
        ]
        for ch in result.channel_stats:
            lines.append(
                f"  ch{ch.channel_id} ({ch.channel_name}): n={ch.sample_count} pulses={ch.pulse_count} "
                f"p50={ch.p50_us:.1f}us p95={ch.p95_us:.1f}us p99={ch.p99_us:.1f}us max={ch.max_us:.1f}us spikes={ch.spike_count}"
            )
        lines.append("-" * 78)
        lines.append(f"Priority Inversion Windows Detected: {len(result.priority_inversions)}")
        for pi in result.priority_inversions:
            lines.append(
                f"  [PI#{pi.window_id} {pi.severity}] {pi.start_us/1000:.2f}..{pi.end_us/1000:.2f} ms ({pi.duration_us:.0f} us)"
            )
            lines.append(
                f"    High: {pi.high_thread} (P{pi.high_prio}) blocked on {pi.mutex_or_channel} "
                f"held by Low: {pi.low_holder_thread} (P{pi.low_prio}), preempted by Med: {pi.medium_preemptor_thread} (P{pi.medium_prio})"
            )
            lines.append(f"    Fix : {pi.recommendation}")
        if result.deadline_reports:
            lines.append("-" * 78)
            lines.append("Periodic Deadline Jitter:")
            for dl in result.deadline_reports:
                lines.append(
                    f"  {dl.thread_label}: nominal={dl.expected_period_us:.0f}us missed={dl.missed_deadlines}/{dl.sample_count} "
                    f"max_jitter={dl.max_jitter_us:.1f}us p99_period={dl.p99_period_us:.1f}us"
                )
        output = "\n".join(lines) + "\n"

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(output, encoding="utf-8")
        print(f"Wrote .kev analysis to {out_p}")
    else:
        sys.stdout.write(output)
    return 0


def _cmd_analyze_slog2(args: argparse.Namespace) -> int:
    kev_dict = analyze_kev_file(args.kev).to_dict() if args.kev else None
    result = analyze_slog2_file(args.logfile, kev_analysis=kev_dict)

    if args.format == "json":
        output = result.to_json()
    else:
        lines = [
            f"QNX Pulse slog2info Analysis: {Path(result.source_path).name}",
            f"Entries: {result.total_entries} | Span: {result.span_ms:.1f} ms | Parse Errors: {result.parsed_errors}",
            f"Severities: {json.dumps(result.severity_counts)}",
            "-" * 78,
            "Buffers:",
        ]
        for b in result.buffer_stats:
            lines.append(
                f"  {b['buffer']:18s} entries={b['entries']:3d} warn/err={b['error_or_warn']:2d} "
                f"page_util={b['page_utilization_pct']:5.1f}%"
            )
        if result.burst_windows:
            lines.append("-" * 78)
            lines.append(f"Severity Burst Windows ({len(result.burst_windows)}):")
            for bw in result.burst_windows:
                lines.append(
                    f"  {bw['start_ms']:.1f}..{bw['end_ms']:.1f} ms: {bw['count']} alerts "
                    f"(peak {bw['highest_severity']}) buffers={','.join(bw['buffers'])}"
                )
        if result.correlations:
            lines.append("-" * 78)
            lines.append(f"Correlated Kernel Trace Events ({len(result.correlations)}):")
            for c in result.correlations:
                lines.append(
                    f"  +{c.slog_rel_ms:.1f}ms [{c.correlated_event_type} dt={c.delta_ms:.2f}ms] "
                    f"{c.buffer_name}: {c.message}"
                )
                lines.append(f"    -> {c.detail}")
        output = "\n".join(lines) + "\n"

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(output, encoding="utf-8")
        print(f"Wrote slog2 analysis to {out_p}")
    else:
        sys.stdout.write(output)
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    kev_res = analyze_kev_file(args.kev).to_dict()
    slog2_res = analyze_slog2_file(args.slog2, kev_analysis=kev_res).to_dict() if args.slog2 else None
    ifs_res = lint_ifs_file(args.ifs).to_dict() if args.ifs else None

    html_doc = render_dashboard_html(
        kev_data=kev_res,
        slog2_data=slog2_res,
        ifs_data=ifs_res,
        title=args.title,
    )
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(html_doc, encoding="utf-8")
    print(f"Generated interactive QNX Pulse telemetry report: {out_p}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    serve_report(args.report, host=args.host, port=args.port)
    return 0


def _cmd_demo_fixtures(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = generate_demo_kev_fixtures(
        out_kev_path=out_dir / "qnx8_sensor_capture.kev",
        out_txt_path=out_dir / "qnx8_sensor_capture.txt",
        out_slog2_path=out_dir / "slog2info.log",
    )
    print("Generated authentic QNX 8.0 trace and slog2 fixtures:")
    for k, v in paths.items():
        print(f"  {k:18s}: {v}")
    return 0


def _cmd_verify_target(args: argparse.Namespace) -> int:
    report = verify_qnx_target(args.target_dir)
    if args.json:
        print(report.to_json())
    else:
        print(f"QNX 8.0 Target Verification: {report.target_root}")
        print(f"Overall: {'PASS' if report.passed else 'FAIL'} | Hardened IFS Score: {report.ifs_score}/100")
        print("-" * 78)
        for c in report.checks:
            tag = "PASS" if c.passed else "FAIL"
            print(f"[{tag}] {c.name:28s} {c.detail}")
    return 0 if report.passed else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qnx-pulse",
        description="QNX Pulse: Host observability, IPC tracer, priority-inversion detector, and mkifs linter for QNX 8.0",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ifs = sub.add_parser("lint-ifs", help="Audit a QNX 8.0 mkifs .build file for security and determinism")
    p_ifs.add_argument("buildfile", help="Path to QNX .build file")
    p_ifs.add_argument("--format", choices=["text", "json", "sarif", "markdown"], default="text")
    p_ifs.add_argument("--out", help="Optional output file path")
    p_ifs.add_argument("--no-require-instr", action="store_true", help="Do not warn if procnto-smp-instr is omitted")
    p_ifs.set_defaults(func=_cmd_lint_ifs)

    p_kev = sub.add_parser("analyze-kev", help="Analyze a QNX tracelogger .kev binary or traceprinter text capture")
    p_kev.add_argument("tracefile", help="Path to .kev binary or traceprinter text file")
    p_kev.add_argument("--format", choices=["text", "json"], default="text")
    p_kev.add_argument("--out", help="Optional output file path")
    p_kev.set_defaults(func=_cmd_analyze_kev)

    p_slog = sub.add_parser("analyze-slog2", help="Parse QNX slog2info output and correlate with .kev trace spikes")
    p_slog.add_argument("logfile", help="Path to slog2info text log")
    p_slog.add_argument("--kev", help="Optional .kev trace file for IPC / priority inversion correlation")
    p_slog.add_argument("--format", choices=["text", "json"], default="text")
    p_slog.add_argument("--out", help="Optional output file path")
    p_slog.set_defaults(func=_cmd_analyze_slog2)

    p_rep = sub.add_parser("report", help="Generate self-contained interactive HTML5 telemetry dashboard")
    p_rep.add_argument("--kev", required=True, help="Path to .kev trace file")
    p_rep.add_argument("--slog2", help="Optional path to slog2info log")
    p_rep.add_argument("--ifs", help="Optional path to QNX .build file")
    p_rep.add_argument("--title", default="QNX Pulse 8.0 Telemetry Report")
    p_rep.add_argument("--out", default="report.html", help="Output HTML file path")
    p_rep.set_defaults(func=_cmd_report)

    p_srv = sub.add_parser("serve", help="Serve an HTML report locally over HTTP")
    p_srv.add_argument("--report", default="report.html", help="Path to generated report.html")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)
    p_srv.set_defaults(func=_cmd_serve)

    p_demo = sub.add_parser("demo-fixtures", help="Generate realistic QNX 8.0 .kev binary, traceprinter, and slog2 fixtures")
    p_demo.add_argument("--out-dir", default="samples", help="Directory to write sample fixtures")
    p_demo.set_defaults(func=_cmd_demo_fixtures)

    p_ver = sub.add_parser("verify-target", help="Verify QNX 8.0 C target sources, CMake toolchain, and IFS buildfiles")
    p_ver.add_argument("--target-dir", default="target/qnx8_sensor_hub", help="Path to QNX 8.0 target directory")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output")
    p_ver.set_defaults(func=_cmd_verify_target)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
