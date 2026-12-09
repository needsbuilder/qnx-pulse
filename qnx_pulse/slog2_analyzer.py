"""QNX 8.0 slog2info log parser, severity burst analyzer, and IPC spike correlator.

Parses standard QNX slog2info output:
  Mon DD HH:MM:SS.mmm buffer_name.pid  severity  code  message
Maps QNX <sys/slog2.h> severity codes (0=SLOG2_SHUTDOWN .. 7=SLOG2_DEBUG2),
computes per-buffer saturation/rates, detects error burst windows, and
correlates log anomalies against .kev IPC latency spikes and priority
inversion episodes.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SLOG2_SEVERITY_MAP = {
    0: "SLOG2_SHUTDOWN",
    1: "SLOG2_CRITICAL",
    2: "SLOG2_ERROR",
    3: "SLOG2_WARNING",
    4: "SLOG2_NOTICE",
    5: "SLOG2_INFO",
    6: "SLOG2_DEBUG1",
    7: "SLOG2_DEBUG2",
}

SLOG2_LINE_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\.(?P<ms>\d{3})\s+"
    r"(?P<buffer>[A-Za-z0-9_.\-/]+?)\.(?P<pid>\d+)\s+"
    r"(?P<sev>[0-7])\s+(?P<code>\d+)\s+(?P<msg>.+)$"
)


@dataclass
class Slog2Entry:
    timestamp_str: str
    rel_ms: float
    buffer_name: str
    pid: int
    severity_num: int
    severity_name: str
    code: int
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Slog2Correlation:
    slog_rel_ms: float
    buffer_name: str
    severity_name: str
    message: str
    correlated_event_type: str
    correlated_time_ms: float
    delta_ms: float
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Slog2AnalysisResult:
    source_path: str
    total_entries: int
    parsed_errors: int
    span_ms: float
    severity_counts: dict[str, int]
    buffer_stats: list[dict[str, Any]]
    burst_windows: list[dict[str, Any]]
    correlations: list[Slog2Correlation]
    entries: list[Slog2Entry]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "total_entries": self.total_entries,
            "parsed_errors": self.parsed_errors,
            "span_ms": round(self.span_ms, 3),
            "severity_counts": self.severity_counts,
            "buffer_stats": self.buffer_stats,
            "burst_windows": self.burst_windows,
            "correlations": [c.to_dict() for c in self.correlations],
            "entries": [e.to_dict() for e in self.entries],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


def _hms_ms_to_ms(hour: int, minute: int, second: int, ms: int) -> float:
    return ((hour * 3600 + minute * 60 + second) * 1000.0) + float(ms)


def parse_slog2_text(text: str) -> tuple[list[Slog2Entry], int]:
    raw_items: list[tuple[float, str, str, int, int, int, str]] = []
    parse_errors = 0

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = SLOG2_LINE_RE.match(line)
        if not m:
            parse_errors += 1
            continue
        abs_ms = _hms_ms_to_ms(
            int(m.group("hour")),
            int(m.group("minute")),
            int(m.group("second")),
            int(m.group("ms")),
        )
        ts_str = f"{m.group('month')} {int(m.group('day')):02d} {m.group('hour')}:{m.group('minute')}:{m.group('second')}.{m.group('ms')}"
        raw_items.append(
            (
                abs_ms,
                ts_str,
                m.group("buffer"),
                int(m.group("pid")),
                int(m.group("sev")),
                int(m.group("code")),
                m.group("msg").strip(),
            )
        )

    if not raw_items:
        return [], parse_errors

    base_ms = raw_items[0][0]
    entries: list[Slog2Entry] = []
    for abs_ms, ts_str, buf, pid, sev, code, msg in raw_items:
        rel_ms = abs_ms - base_ms
        if rel_ms < 0:
            rel_ms += 86_400_000.0
        entries.append(
            Slog2Entry(
                timestamp_str=ts_str,
                rel_ms=round(rel_ms, 3),
                buffer_name=buf,
                pid=pid,
                severity_num=sev,
                severity_name=SLOG2_SEVERITY_MAP.get(sev, f"SLOG2_{sev}"),
                code=code,
                message=msg,
            )
        )
    return entries, parse_errors


def analyze_slog2_text(
    text: str,
    source_path: str = "<memory>.log",
    kev_analysis: dict[str, Any] | None = None,
) -> Slog2AnalysisResult:
    entries, parse_errors = parse_slog2_text(text)
    span_ms = (entries[-1].rel_ms - entries[0].rel_ms) if len(entries) >= 2 else 0.0

    sev_counter: Counter[str] = Counter()
    buf_counts: Counter[str] = Counter()
    buf_errors: Counter[str] = Counter()
    buf_bytes: Counter[str] = Counter()

    for e in entries:
        sev_counter[e.severity_name] += 1
        buf_counts[e.buffer_name] += 1
        buf_bytes[e.buffer_name] += len(e.message) + 48
        if e.severity_num <= 3:  # SHUTDOWN, CRITICAL, ERROR, WARNING
            buf_errors[e.buffer_name] += 1

    # Estimate buffer saturation against a standard 4KB single slog2 buffer page
    page_bytes = 4096.0
    buffer_stats = []
    for buf, count in sorted(buf_counts.items(), key=lambda x: -x[1]):
        est_bytes = buf_bytes[buf]
        buffer_stats.append(
            {
                "buffer": buf,
                "entries": count,
                "error_or_warn": buf_errors[buf],
                "estimated_bytes": est_bytes,
                "page_utilization_pct": round(min(100.0, (est_bytes / page_bytes) * 100.0), 1),
            }
        )

    # Detect severity burst windows (>=2 warning/error/critical entries within 10 ms)
    high_sev = [e for e in entries if e.severity_num <= 3]
    burst_windows: list[dict[str, Any]] = []
    i = 0
    while i < len(high_sev):
        start_e = high_sev[i]
        j = i
        while j + 1 < len(high_sev) and (high_sev[j + 1].rel_ms - start_e.rel_ms) <= 10.0:
            j += 1
        cluster = high_sev[i : j + 1]
        if len(cluster) >= 2:
            burst_windows.append(
                {
                    "start_ms": cluster[0].rel_ms,
                    "end_ms": cluster[-1].rel_ms,
                    "count": len(cluster),
                    "highest_severity": min(cluster, key=lambda x: x.severity_num).severity_name,
                    "buffers": sorted({c.buffer_name for c in cluster}),
                }
            )
            i = j + 1
        else:
            i += 1

    # Correlate slog2 warning/error entries against .kev priority inversions and IPC spikes
    correlations: list[Slog2Correlation] = []
    if kev_analysis:
        pi_windows = kev_analysis.get("priority_inversions", [])
        ipc_samples = kev_analysis.get("ipc_samples", [])
        spike_samples = [s for s in ipc_samples if s.get("rtt_us", 0) >= 400.0]

        for e in high_sev:
            for pi in pi_windows:
                pi_mid_ms = ((pi["start_us"] + pi["end_us"]) / 2.0) / 1000.0
                delta = abs(e.rel_ms - pi_mid_ms)
                if delta <= 6.0:
                    correlations.append(
                        Slog2Correlation(
                            slog_rel_ms=e.rel_ms,
                            buffer_name=e.buffer_name,
                            severity_name=e.severity_name,
                            message=e.message,
                            correlated_event_type="PRIORITY_INVERSION",
                            correlated_time_ms=round(pi_mid_ms, 3),
                            delta_ms=round(delta, 3),
                            detail=(
                                f"PI#{pi['window_id']}: {pi['high_thread']} blocked {pi['duration_us']} us "
                                f"on {pi['mutex_or_channel']} (preempted by {pi['medium_preemptor_thread']})"
                            ),
                        )
                    )
                    break
            else:
                for sp in spike_samples:
                    sp_ms = sp["timestamp_us"] / 1000.0
                    delta = abs(e.rel_ms - sp_ms)
                    if delta <= 6.0:
                        correlations.append(
                            Slog2Correlation(
                                slog_rel_ms=e.rel_ms,
                                buffer_name=e.buffer_name,
                                severity_name=e.severity_name,
                                message=e.message,
                                correlated_event_type="IPC_LATENCY_SPIKE",
                                correlated_time_ms=round(sp_ms, 3),
                                delta_ms=round(delta, 3),
                                detail=f"Channel {sp['channel_id']} RTT spike {sp['rtt_us']} us ({sp['client']})",
                            )
                        )
                        break

    return Slog2AnalysisResult(
        source_path=source_path,
        total_entries=len(entries),
        parsed_errors=parse_errors,
        span_ms=span_ms,
        severity_counts=dict(sev_counter),
        buffer_stats=buffer_stats,
        burst_windows=burst_windows,
        correlations=correlations,
        entries=entries,
    )


def analyze_slog2_file(
    path: str | Path,
    kev_analysis: dict[str, Any] | None = None,
) -> Slog2AnalysisResult:
    p = Path(path)
    return analyze_slog2_text(p.read_text(encoding="utf-8"), source_path=str(p), kev_analysis=kev_analysis)
