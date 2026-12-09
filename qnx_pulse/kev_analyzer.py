"""QNX Neutrino 8.0 tracelogger (.kev) binary and traceprinter text analyzer.

Implements authentic QNX <sys/trace.h> header parsing (TRACE_HEADER_BEGIN ..
TRACE_HEADER_END, TRACE_SYSNAME=QNX, TRACE_SYS_RELEASE=8.0.0, TRACE_MACHINE,
TRACE_CYCLES_PER_SEC) and 16-byte simple event records (struct traceevent).

Computes per-channel IPC round-trip latency (p50/p95/p99/max in microseconds),
detects classic priority inversion windows (high-priority thread blocked on a
mutex or IPC reply held by a low-priority thread while a medium-priority thread
preempts), tracks periodic deadline misses/jitter, and generates realistic
QNX 8.0 .kev binary fixtures for deterministic offline testing.
"""

from __future__ import annotations

import json
import math
import re
import struct
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# Authentic QNX <sys/trace.h> event classes
NTO_TRACE_CONTROL = 0
NTO_TRACE_INTENTER = 1
NTO_TRACE_KERCALL = 2
NTO_TRACE_THREAD = 5
NTO_TRACE_COMM = 8
NTO_TRACE_USER = 10

# Control events
NTO_TRACE_CONTROLTIME = 1

# Thread state events (_NTO_TRACE_TH*)
TH_DEAD = 0
TH_RUNNING = 1
TH_READY = 2
TH_STOPPED = 3
TH_SEND = 4
TH_RECEIVE = 5
TH_REPLY = 6
TH_STACK = 7
TH_WAITTHREAD = 8
TH_WAITPAGE = 9
TH_SIGSUSPEND = 10
TH_SIGWAITINFO = 11
TH_NANOSLEEP = 12
TH_MUTEX = 13
TH_CONDVAR = 14
TH_JOIN = 15
TH_INTR = 16
TH_SEM = 17
TH_WAITCTX = 18

THREAD_STATE_NAMES = {
    TH_DEAD: "THDEAD",
    TH_RUNNING: "THRUNNING",
    TH_READY: "THREADY",
    TH_STOPPED: "THSTOPPED",
    TH_SEND: "THSEND",
    TH_RECEIVE: "THRECEIVE",
    TH_REPLY: "THREPLY",
    TH_NANOSLEEP: "THNANOSLEEP",
    TH_MUTEX: "THMUTEX",
    TH_CONDVAR: "THCONDVAR",
}

# Comm events (_NTO_TRACE_COMM_*)
COMM_SMSG = 0
COMM_SPULSE = 1
COMM_RMSG = 2
COMM_RPULSE = 3
COMM_SPULSE_EXE = 4
COMM_SPULSE_DIS = 5
COMM_SPULSE_DEA = 6
COMM_SPULSE_UN = 7
COMM_SPULSE_QUN = 8
COMM_SIGNAL = 9
COMM_REPLY = 10
COMM_ERROR = 11

COMM_EVENT_NAMES = {
    COMM_SMSG: "SND_MESSAGE",
    COMM_SPULSE: "SND_PULSE",
    COMM_RMSG: "REC_MESSAGE",
    COMM_RPULSE: "REC_PULSE",
    COMM_REPLY: "REPLY_MESSAGE",
    COMM_ERROR: "IPC_ERROR",
}

# User events (_NTO_TRACE_USERFIRST + offset)
USER_MUTEX_ACQUIRE = 1
USER_MUTEX_RELEASE = 2
USER_DEADLINE_TICK = 3
USER_MARKER = 4

# Header encoding helper matching QNX <sys/trace.h> bit layout
# Bits 31..30: struct type (0x1 = SIMPLE 16-byte)
# Bits 29..24: CPU id (0..63)
# Bits 14..10: Event class (5 bits)
# Bits  9..0 : Event id (10 bits)
STRUCT_SIMPLE = 0x1


def encode_trace_header(event_class: int, event_id: int, cpu: int = 0) -> int:
    return (
        ((STRUCT_SIMPLE & 0x3) << 30)
        | ((cpu & 0x3F) << 24)
        | ((event_class & 0x1F) << 10)
        | (event_id & 0x3FF)
    )


def decode_trace_header(word: int) -> tuple[int, int, int, int]:
    struct_type = (word >> 30) & 0x3
    cpu = (word >> 24) & 0x3F
    event_class = (word >> 10) & 0x1F
    event_id = word & 0x3FF
    return struct_type, cpu, event_class, event_id


@dataclass
class TraceEventRecord:
    timestamp_us: float
    cpu: int
    event_class: int
    event_id: int
    class_name: str
    event_name: str
    pid: int = 0
    tid: int = 0
    priority: int = 0
    channel_id: int = 0
    extra: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PriorityInversionWindow:
    window_id: int
    start_us: float
    end_us: float
    duration_us: float
    high_thread: str
    high_prio: int
    low_holder_thread: str
    low_prio: int
    medium_preemptor_thread: str
    medium_prio: int
    mutex_or_channel: str
    cpu: int
    severity: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ChannelLatencyStats:
    channel_id: int
    channel_name: str
    sample_count: int
    pulse_count: int
    min_us: float
    p50_us: float
    p95_us: float
    p99_us: float
    max_us: float
    mean_us: float
    spike_count: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DeadlineJitterReport:
    thread_label: str
    expected_period_us: float
    sample_count: int
    missed_deadlines: int
    max_jitter_us: float
    p99_period_us: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class KevAnalysisResult:
    source_path: str
    format_detected: str
    header: dict[str, str]
    cycles_per_sec: int
    total_events: int
    duration_us: float
    cpu_count: int
    threads: dict[str, dict[str, Any]]
    channel_stats: list[ChannelLatencyStats]
    ipc_samples: list[dict[str, Any]]
    priority_inversions: list[PriorityInversionWindow]
    deadline_reports: list[DeadlineJitterReport]
    timeline_slices: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "format_detected": self.format_detected,
            "header": self.header,
            "cycles_per_sec": self.cycles_per_sec,
            "total_events": self.total_events,
            "duration_us": round(self.duration_us, 3),
            "cpu_count": self.cpu_count,
            "threads": self.threads,
            "channel_stats": [c.to_dict() for c in self.channel_stats],
            "ipc_samples": self.ipc_samples,
            "priority_inversions": [p.to_dict() for p in self.priority_inversions],
            "deadline_reports": [d.to_dict() for d in self.deadline_reports],
            "timeline_slices": self.timeline_slices,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def parse_kev_binary(data: bytes) -> tuple[dict[str, str], list[TraceEventRecord]]:
    """Parse authentic QNX 8.0 binary .kev trace file (ASCII header + 16-byte events)."""
    marker_begin = b"TRACE_HEADER_BEGIN"
    marker_end = b"TRACE_HEADER_END"
    idx_begin = data.find(marker_begin)
    idx_end = data.find(marker_end)
    if idx_begin == -1 or idx_end == -1:
        raise ValueError("Invalid QNX .kev binary: missing TRACE_HEADER_BEGIN / TRACE_HEADER_END markers.")

    header_raw = data[idx_begin:idx_end].decode("ascii", errors="replace")
    header: dict[str, str] = {}
    for line in header_raw.splitlines():
        line = line.strip().strip("\x00")
        if "::" in line:
            _, kv = line.split("::", 1)
            kv = kv.strip()
            if "=" in kv:
                k, v = kv.split("=", 1)
                header[k.strip()] = v.strip()
        elif "=" in line:
            k, v = line.split("=", 1)
            header[k.strip()] = v.strip()

    # Binary records start immediately after TRACE_HEADER_END + optional padding/NUL/newline aligned to 4 bytes
    payload_offset = idx_end + len(marker_end)
    while payload_offset < len(data) and data[payload_offset : payload_offset + 1] in (b"\n", b"\r", b"\x00"):
        payload_offset += 1

    cycles_per_sec = int(header.get("TRACE_CYCLES_PER_SEC", "62500000"))
    if cycles_per_sec <= 0:
        cycles_per_sec = 62500000

    endian = "<" if header.get("TRACE_LITTLE_ENDIAN", "TRUE").upper() != "FALSE" else ">"
    rec_fmt = f"{endian}IIII"
    rec_size = struct.calcsize(rec_fmt)

    events: list[TraceEventRecord] = []
    time_msb = 0
    last_low = 0

    usable_len = ((len(data) - payload_offset) // rec_size) * rec_size
    for off in range(payload_offset, payload_offset + usable_len, rec_size):
        word, d0, d1, d2 = struct.unpack_from(rec_fmt, data, off)
        _, cpu, ev_class, ev_id = decode_trace_header(word)

        if ev_class == NTO_TRACE_CONTROL and ev_id == NTO_TRACE_CONTROLTIME:
            time_msb = d1
            last_low = d0
            continue

        if d0 < last_low and (last_low - d0) > 0x80000000:
            time_msb += 1
        last_low = d0

        cycles = (time_msb << 32) | d0
        ts_us = (cycles / cycles_per_sec) * 1_000_000.0

        if ev_class == NTO_TRACE_THREAD:
            pid = (d1 >> 16) & 0xFFFF
            tid = d1 & 0xFFFF
            prio = (d2 >> 16) & 0xFFFF
            extra = d2 & 0xFFFF
            events.append(
                TraceEventRecord(
                    timestamp_us=ts_us,
                    cpu=cpu,
                    event_class=ev_class,
                    event_id=ev_id,
                    class_name="THREAD",
                    event_name=THREAD_STATE_NAMES.get(ev_id, f"TH_{ev_id}"),
                    pid=pid,
                    tid=tid,
                    priority=prio,
                    extra=extra,
                )
            )
        elif ev_class == NTO_TRACE_COMM:
            pid = (d1 >> 16) & 0xFFFF
            tid = d1 & 0xFFFF
            chid = (d2 >> 16) & 0xFFFF
            extra = d2 & 0xFFFF
            events.append(
                TraceEventRecord(
                    timestamp_us=ts_us,
                    cpu=cpu,
                    event_class=ev_class,
                    event_id=ev_id,
                    class_name="COMM",
                    event_name=COMM_EVENT_NAMES.get(ev_id, f"COMM_{ev_id}"),
                    pid=pid,
                    tid=tid,
                    channel_id=chid,
                    extra=extra,
                )
            )
        elif ev_class == NTO_TRACE_USER:
            pid = (d1 >> 16) & 0xFFFF
            tid = d1 & 0xFFFF
            prio = (d2 >> 16) & 0xFFFF
            extra = d2 & 0xFFFF
            ev_names = {
                USER_MUTEX_ACQUIRE: "MUTEX_ACQUIRE",
                USER_MUTEX_RELEASE: "MUTEX_RELEASE",
                USER_DEADLINE_TICK: "DEADLINE_TICK",
                USER_MARKER: "USER_MARKER",
            }
            events.append(
                TraceEventRecord(
                    timestamp_us=ts_us,
                    cpu=cpu,
                    event_class=ev_class,
                    event_id=ev_id,
                    class_name="USER",
                    event_name=ev_names.get(ev_id, f"USER_{ev_id}"),
                    pid=pid,
                    tid=tid,
                    priority=prio,
                    extra=extra,
                )
            )

    return header, events


TRACEPRINTER_LINE_RE = re.compile(
    r"^t:(?P<ts>[0-9.]+)us\s+CPU:(?P<cpu>\d+)\s+(?P<cls>THREAD|COMM|USER)\s+(?P<ev>[A-Z0-9_]+)\s+"
    r"pid:(?P<pid>\d+)\s+tid:(?P<tid>\d+)(?:\s+prio:(?P<prio>\d+))?(?:\s+chid:(?P<chid>\d+))?(?:\s+extra:(?P<extra>\d+))?"
)


def parse_traceprinter_text(text: str) -> tuple[dict[str, str], list[TraceEventRecord]]:
    """Parse QNX traceprinter text output."""
    header: dict[str, str] = {}
    events: list[TraceEventRecord] = []
    inv_thread = {v: k for k, v in THREAD_STATE_NAMES.items()}
    inv_comm = {v: k for k, v in COMM_EVENT_NAMES.items()}
    inv_user = {
        "MUTEX_ACQUIRE": USER_MUTEX_ACQUIRE,
        "MUTEX_RELEASE": USER_MUTEX_RELEASE,
        "DEADLINE_TICK": USER_DEADLINE_TICK,
        "USER_MARKER": USER_MARKER,
    }

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("TRACE_") and "=" in line:
            k, v = line.split("=", 1)
            header[k.strip()] = v.strip()
            continue
        m = TRACEPRINTER_LINE_RE.match(line)
        if not m:
            continue
        cls_name = m.group("cls")
        ev_name = m.group("ev")
        if cls_name == "THREAD":
            ev_class = NTO_TRACE_THREAD
            ev_id = inv_thread.get(ev_name, 0)
        elif cls_name == "COMM":
            ev_class = NTO_TRACE_COMM
            ev_id = inv_comm.get(ev_name, 0)
        else:
            ev_class = NTO_TRACE_USER
            ev_id = inv_user.get(ev_name, USER_MARKER)

        events.append(
            TraceEventRecord(
                timestamp_us=float(m.group("ts")),
                cpu=int(m.group("cpu")),
                event_class=ev_class,
                event_id=ev_id,
                class_name=cls_name,
                event_name=ev_name,
                pid=int(m.group("pid")),
                tid=int(m.group("tid")),
                priority=int(m.group("prio") or 0),
                channel_id=int(m.group("chid") or 0),
                extra=int(m.group("extra") or 0),
            )
        )
    return header, events


def analyze_events(
    header: dict[str, str],
    events: list[TraceEventRecord],
    source_path: str = "<memory>.kev",
    format_detected: str = "binary_kev",
) -> KevAnalysisResult:
    """Analyze parsed QNX Neutrino trace events for IPC RTT, priority inversion, and jitter."""
    events_sorted = sorted(events, key=lambda e: e.timestamp_us)
    t0 = events_sorted[0].timestamp_us if events_sorted else 0.0
    t_end = events_sorted[-1].timestamp_us if events_sorted else 0.0
    duration_us = max(0.0, t_end - t0)

    # Known friendly names from header metadata if present (e.g., TRACE_THREAD_1001_1=sensor_server)
    thread_names: dict[tuple[int, int], str] = {}
    channel_names: dict[int, str] = {}
    for k, v in header.items():
        if k.startswith("TRACE_THREAD_"):
            parts = k.replace("TRACE_THREAD_", "").split("_")
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                thread_names[(int(parts[0]), int(parts[1]))] = v
        elif k.startswith("TRACE_CHANNEL_"):
            cid_s = k.replace("TRACE_CHANNEL_", "")
            if cid_s.isdigit():
                channel_names[int(cid_s)] = v

    threads: dict[str, dict[str, Any]] = {}
    cpus_seen: set[int] = set()

    def thread_key(pid: int, tid: int) -> str:
        name = thread_names.get((pid, tid), f"pid{pid}:tid{tid}")
        return f"{name} ({pid}:{tid})"

    # Track thread slices for Gantt visualization
    active_run: dict[int, tuple[str, int, float]] = {}  # cpu -> (tkey, prio, start_us)
    timeline_slices: list[dict[str, Any]] = []

    # Track IPC MsgSend -> Reply RTT per (pid, tid, chid)
    pending_sends: dict[tuple[int, int, int], float] = {}
    channel_latencies: dict[int, list[float]] = defaultdict(list)
    channel_pulses: dict[int, int] = defaultdict(int)
    ipc_samples: list[dict[str, Any]] = []

    # Track mutex ownership and blocked threads for priority inversion detection
    mutex_holder: dict[int, tuple[int, int, int]] = {}  # mutex_id -> (pid, tid, prio)
    blocked_on_mutex: dict[tuple[int, int], tuple[int, int, float]] = {}  # (pid, tid) -> (mutex_id, prio, since_us)
    thread_prio_map: dict[tuple[int, int], int] = {}

    # Track active priority inversion episode per (high_thread, mutex_id)
    active_pi: dict[tuple[tuple[int, int], int], dict[str, Any]] = {}
    priority_inversions: list[PriorityInversionWindow] = []
    pi_counter = 0

    # Track deadline ticks per thread
    deadline_ticks: dict[tuple[int, int], list[tuple[float, int]]] = defaultdict(list)

    for ev in events_sorted:
        cpus_seen.add(ev.cpu)
        rel_ts = ev.timestamp_us - t0
        tk = thread_key(ev.pid, ev.tid)
        if ev.pid > 0:
            if tk not in threads:
                threads[tk] = {
                    "pid": ev.pid,
                    "tid": ev.tid,
                    "name": thread_names.get((ev.pid, ev.tid), f"pid{ev.pid}:tid{ev.tid}"),
                    "max_priority": ev.priority,
                    "min_priority": ev.priority if ev.priority > 0 else 999,
                    "run_time_us": 0.0,
                    "events": 0,
                }
            threads[tk]["events"] += 1
            if ev.priority > 0:
                thread_prio_map[(ev.pid, ev.tid)] = ev.priority
                threads[tk]["max_priority"] = max(threads[tk]["max_priority"], ev.priority)
                threads[tk]["min_priority"] = min(threads[tk]["min_priority"], ev.priority)

        # Mutex acquire / release user trace markers
        if ev.event_class == NTO_TRACE_USER:
            if ev.event_id == USER_MUTEX_ACQUIRE:
                mutex_id = ev.extra
                prio = ev.priority or thread_prio_map.get((ev.pid, ev.tid), 10)
                mutex_holder[mutex_id] = (ev.pid, ev.tid, prio)
                # If this thread was previously blocked on this mutex, unblock and close PI
                blocked_on_mutex.pop((ev.pid, ev.tid), None)
                pi_key = ((ev.pid, ev.tid), mutex_id)
                if pi_key in active_pi:
                    ep = active_pi.pop(pi_key)
                    dur = rel_ts - ep["start_us"]
                    if dur > 0:
                        pi_counter += 1
                        priority_inversions.append(
                            PriorityInversionWindow(
                                window_id=pi_counter,
                                start_us=round(ep["start_us"], 2),
                                end_us=round(rel_ts, 2),
                                duration_us=round(dur, 2),
                                high_thread=ep["high_thread"],
                                high_prio=ep["high_prio"],
                                low_holder_thread=ep["low_thread"],
                                low_prio=ep["low_prio"],
                                medium_preemptor_thread=ep["med_thread"],
                                medium_prio=ep["med_prio"],
                                mutex_or_channel=f"mutex#0x{mutex_id:04x}",
                                cpu=ep["cpu"],
                                severity="CRITICAL" if dur >= 1500.0 else "WARNING",
                                recommendation=(
                                    "Enable PTHREAD_PRIO_INHERIT on shared pthread_mutexattr_t and avoid "
                                    "_NTO_CHF_FIXED_PRIORITY on safety-critical QNX channels."
                                ),
                            )
                        )
            elif ev.event_id == USER_MUTEX_RELEASE:
                mutex_id = ev.extra
                holder = mutex_holder.get(mutex_id)
                if holder and holder[0] == ev.pid and holder[1] == ev.tid:
                    mutex_holder.pop(mutex_id, None)
                    # Close any open PI windows waiting on this mutex
                    to_close = [k for k in active_pi if k[1] == mutex_id]
                    for pi_key in to_close:
                        ep = active_pi.pop(pi_key)
                        dur = rel_ts - ep["start_us"]
                        if dur > 0:
                            pi_counter += 1
                            priority_inversions.append(
                                PriorityInversionWindow(
                                    window_id=pi_counter,
                                    start_us=round(ep["start_us"], 2),
                                    end_us=round(rel_ts, 2),
                                    duration_us=round(dur, 2),
                                    high_thread=ep["high_thread"],
                                    high_prio=ep["high_prio"],
                                    low_holder_thread=ep["low_thread"],
                                    low_prio=ep["low_prio"],
                                    medium_preemptor_thread=ep["med_thread"],
                                    medium_prio=ep["med_prio"],
                                    mutex_or_channel=f"mutex#0x{mutex_id:04x}",
                                    cpu=ep["cpu"],
                                    severity="CRITICAL" if dur >= 1500.0 else "WARNING",
                                    recommendation=(
                                        "Enable PTHREAD_PRIO_INHERIT on shared pthread_mutexattr_t and avoid "
                                        "_NTO_CHF_FIXED_PRIORITY on safety-critical QNX channels."
                                    ),
                                )
                            )
            elif ev.event_id == USER_DEADLINE_TICK:
                # extra carries nominal period in microseconds (e.g., 5000 us = 5 ms)
                deadline_ticks[(ev.pid, ev.tid)].append((rel_ts, ev.extra or 5000))

        # Thread state transitions
        elif ev.event_class == NTO_TRACE_THREAD:
            if ev.event_id == TH_MUTEX:
                mutex_id = ev.extra
                prio = ev.priority or thread_prio_map.get((ev.pid, ev.tid), 10)
                blocked_on_mutex[(ev.pid, ev.tid)] = (mutex_id, prio, rel_ts)
            elif ev.event_id == TH_RUNNING:
                # Close previous running slice on this CPU
                if ev.cpu in active_run:
                    prev_tk, prev_prio, prev_start = active_run[ev.cpu]
                    dur = rel_ts - prev_start
                    if dur > 0.1:
                        threads[prev_tk]["run_time_us"] += dur
                        if len(timeline_slices) < 600:
                            timeline_slices.append(
                                {
                                    "cpu": ev.cpu,
                                    "thread": prev_tk,
                                    "priority": prev_prio,
                                    "start_us": round(prev_start, 2),
                                    "end_us": round(rel_ts, 2),
                                    "duration_us": round(dur, 2),
                                }
                            )
                cur_prio = ev.priority or thread_prio_map.get((ev.pid, ev.tid), 10)
                active_run[ev.cpu] = (tk, cur_prio, rel_ts)

                # Priority Inversion detection:
                # If a high-priority thread H is blocked on mutex M held by low-priority L,
                # and now a medium-priority thread M_thr runs with low_prio < cur_prio < high_prio!
                for (h_pid, h_tid), (mutex_id, h_prio, _) in list(blocked_on_mutex.items()):
                    holder = mutex_holder.get(mutex_id)
                    if not holder:
                        continue
                    l_pid, l_tid, l_prio = holder
                    if l_prio < cur_prio < h_prio and (ev.pid, ev.tid) != (l_pid, l_tid):
                        pi_key = ((h_pid, h_tid), mutex_id)
                        if pi_key not in active_pi:
                            active_pi[pi_key] = {
                                "start_us": rel_ts,
                                "high_thread": thread_key(h_pid, h_tid),
                                "high_prio": h_prio,
                                "low_thread": thread_key(l_pid, l_tid),
                                "low_prio": l_prio,
                                "med_thread": tk,
                                "med_prio": cur_prio,
                                "cpu": ev.cpu,
                            }

        # IPC communication events
        elif ev.event_class == NTO_TRACE_COMM:
            if ev.event_id == COMM_SMSG:
                pending_sends[(ev.pid, ev.tid, ev.channel_id)] = rel_ts
            elif ev.event_id == COMM_REPLY:
                send_ts = pending_sends.pop((ev.pid, ev.tid, ev.channel_id), None)
                if send_ts is not None and rel_ts >= send_ts:
                    rtt = rel_ts - send_ts
                    channel_latencies[ev.channel_id].append(rtt)
                    ipc_samples.append(
                        {
                            "timestamp_us": round(rel_ts, 2),
                            "channel_id": ev.channel_id,
                            "channel_name": channel_names.get(ev.channel_id, f"chid_{ev.channel_id}"),
                            "client": tk,
                            "rtt_us": round(rtt, 2),
                        }
                    )
            elif ev.event_id == COMM_SPULSE:
                channel_pulses[ev.channel_id] += 1

    # Flush final running slices
    for cpu, (prev_tk, prev_prio, prev_start) in active_run.items():
        dur = (t_end - t0) - prev_start
        if dur > 0.1:
            threads[prev_tk]["run_time_us"] += dur
            if len(timeline_slices) < 600:
                timeline_slices.append(
                    {
                        "cpu": cpu,
                        "thread": prev_tk,
                        "priority": prev_prio,
                        "start_us": round(prev_start, 2),
                        "end_us": round(t_end - t0, 2),
                        "duration_us": round(dur, 2),
                    }
                )

    for info in threads.values():
        if info["min_priority"] == 999:
            info["min_priority"] = info["max_priority"]
        info["run_time_us"] = round(info["run_time_us"], 2)

    # Channel statistics
    channel_stats: list[ChannelLatencyStats] = []
    all_cids = sorted(set(channel_latencies.keys()) | set(channel_pulses.keys()))
    for cid in all_cids:
        vals = sorted(channel_latencies.get(cid, []))
        pulses = channel_pulses.get(cid, 0)
        if vals:
            p50 = _percentile(vals, 50)
            p95 = _percentile(vals, 95)
            p99 = _percentile(vals, 99)
            spike_thresh = max(p50 * 4.0, 400.0)
            spikes = sum(1 for v in vals if v > spike_thresh)
            channel_stats.append(
                ChannelLatencyStats(
                    channel_id=cid,
                    channel_name=channel_names.get(cid, f"chid_{cid}"),
                    sample_count=len(vals),
                    pulse_count=pulses,
                    min_us=round(vals[0], 2),
                    p50_us=round(p50, 2),
                    p95_us=round(p95, 2),
                    p99_us=round(p99, 2),
                    max_us=round(vals[-1], 2),
                    mean_us=round(sum(vals) / len(vals), 2),
                    spike_count=spikes,
                )
            )
        else:
            channel_stats.append(
                ChannelLatencyStats(
                    channel_id=cid,
                    channel_name=channel_names.get(cid, f"chid_{cid}"),
                    sample_count=0,
                    pulse_count=pulses,
                    min_us=0.0,
                    p50_us=0.0,
                    p95_us=0.0,
                    p99_us=0.0,
                    max_us=0.0,
                    mean_us=0.0,
                    spike_count=0,
                )
            )

    # Deadline jitter analysis
    deadline_reports: list[DeadlineJitterReport] = []
    for (pid, tid), ticks in deadline_ticks.items():
        if len(ticks) < 2:
            continue
        expected_period = float(ticks[0][1])
        deltas = [ticks[i][0] - ticks[i - 1][0] for i in range(1, len(ticks))]
        jitters = [abs(d - expected_period) for d in deltas]
        # Deadline missed if period exceeds nominal by > 15%
        missed = sum(1 for d in deltas if d > expected_period * 1.15)
        deltas_sorted = sorted(deltas)
        deadline_reports.append(
            DeadlineJitterReport(
                thread_label=thread_key(pid, tid),
                expected_period_us=round(expected_period, 2),
                sample_count=len(deltas),
                missed_deadlines=missed,
                max_jitter_us=round(max(jitters), 2),
                p99_period_us=round(_percentile(deltas_sorted, 99), 2),
            )
        )

    cycles_per_sec = int(header.get("TRACE_CYCLES_PER_SEC", "62500000"))
    return KevAnalysisResult(
        source_path=source_path,
        format_detected=format_detected,
        header=header,
        cycles_per_sec=cycles_per_sec,
        total_events=len(events_sorted),
        duration_us=duration_us,
        cpu_count=max(1, len(cpus_seen)),
        threads=threads,
        channel_stats=channel_stats,
        ipc_samples=ipc_samples,
        priority_inversions=priority_inversions,
        deadline_reports=deadline_reports,
        timeline_slices=timeline_slices,
    )


def analyze_kev_file(path: str | Path) -> KevAnalysisResult:
    p = Path(path)
    raw = p.read_bytes()
    if b"TRACE_HEADER_BEGIN" in raw[:4096]:
        header, events = parse_kev_binary(raw)
        return analyze_events(header, events, source_path=str(p), format_detected="binary_kev")
    text = raw.decode("utf-8", errors="replace")
    header, events = parse_traceprinter_text(text)
    return analyze_events(header, events, source_path=str(p), format_detected="traceprinter_text")


def generate_demo_kev_fixtures(
    out_kev_path: str | Path,
    out_txt_path: str | Path | None = None,
    out_slog2_path: str | Path | None = None,
) -> dict[str, str]:
    """Generate authentic QNX 8.0 binary .kev, traceprinter .txt, and correlated slog2info.log fixtures."""
    cycles_per_sec = 62_500_000  # ARMv8 Generic Timer (QEMU virt aarch64le = 62.5 MHz)
    header_lines = [
        "TRACE_HEADER_BEGIN",
        "TRACE_FILE_NAME::TRACE_FILE_NAME=qnx8_sensor_capture.kev",
        "TRACE_DATE::TRACE_DATE=Wed Dec 09 01:00:00 2026",
        "TRACE_VER_MAJOR::TRACE_VER_MAJOR=1",
        "TRACE_VER_MINOR::TRACE_VER_MINOR=1",
        "TRACE_LITTLE_ENDIAN::TRACE_LITTLE_ENDIAN=TRUE",
        "TRACE_ENCODING::TRACE_ENCODING=16BYTE_EVENT",
        "TRACE_BOOT_DATE::TRACE_BOOT_DATE=Wed Dec 09 00:59:42 2026",
        f"TRACE_CYCLES_PER_SEC::TRACE_CYCLES_PER_SEC={cycles_per_sec}",
        "TRACE_CPU_NUM::TRACE_CPU_NUM=2",
        "TRACE_SYSNAME::TRACE_SYSNAME=QNX",
        "TRACE_NODENAME::TRACE_NODENAME=qnx8-qemu-virt",
        "TRACE_SYS_RELEASE::TRACE_SYS_RELEASE=8.0.0",
        "TRACE_SYS_VERSION::TRACE_SYS_VERSION=2026/11/15-14:00:00UTC",
        "TRACE_MACHINE::TRACE_MACHINE=aarch64le",
        "TRACE_THREAD_1001_1::TRACE_THREAD_1001_1=sensor_server",
        "TRACE_THREAD_1002_1::TRACE_THREAD_1002_1=lidar_ctrl_H",
        "TRACE_THREAD_1002_2::TRACE_THREAD_1002_2=telemetry_M",
        "TRACE_THREAD_1002_3::TRACE_THREAD_1002_3=cal_worker_L",
        "TRACE_CHANNEL_1::TRACE_CHANNEL_1=/dev/name/local/qnx_pulse/sensor_hub",
        "TRACE_CHANNEL_2::TRACE_CHANNEL_2=/dev/name/local/qnx_pulse/actuation_cmd",
        "TRACE_HEADER_END\n",
    ]
    header_bytes = ("\n".join(header_lines)).encode("ascii")
    # Pad header to 4-byte boundary
    while len(header_bytes) % 4 != 0:
        header_bytes += b"\x00"

    raw_records: list[tuple[float, int, int, int, int, int, int, int]] = []
    # Tuple: (ts_us, cpu, ev_class, ev_id, pid, tid, hi_d2, lo_d2)

    def add_ev(ts_us: float, cpu: int, cls: int, ev_id: int, pid: int, tid: int, hi_d2: int = 0, lo_d2: int = 0) -> None:
        raw_records.append((ts_us, cpu, cls, ev_id, pid, tid, hi_d2, lo_d2))

    # PIDs / TIDs / Priorities (QNX SCHED_FIFO: higher number = higher priority)
    # sensor_server: 1001:1 prio 32
    # lidar_ctrl_H : 1002:1 prio 45 (periodic 5000 us safety control loop)
    # telemetry_M  : 1002:2 prio 28 (medium-priority burst compression worker)
    # cal_worker_L : 1002:3 prio 14 (low-priority calibration thread sharing mutex 0x0042)
    mutex_id = 0x0042

    # Generate 24 periodic cycles (0 .. 120,000 us = 120 ms)
    for cycle in range(24):
        base = cycle * 5000.0
        # Inject two classic priority inversion anomalies at cycles 7 and 16
        is_pi_cycle = cycle in (7, 16)
        pi_delay = 2850.0 if cycle == 7 else 2180.0

        # Cycle start: low-priority calibration worker runs briefly and acquires mutex
        add_ev(base + 40.0, 0, NTO_TRACE_THREAD, TH_RUNNING, 1002, 3, 14, 0)
        if is_pi_cycle:
            add_ev(base + 90.0, 0, NTO_TRACE_USER, USER_MUTEX_ACQUIRE, 1002, 3, 14, mutex_id)

        # High-priority lidar_ctrl_H wakes up for its 5ms periodic tick
        tick_ts = base + 200.0 + (pi_delay if is_pi_cycle else (cycle % 5) * 8.0)
        add_ev(base + 180.0, 0, NTO_TRACE_THREAD, TH_RUNNING, 1002, 1, 45, 0)

        if is_pi_cycle:
            # High-priority lidar_ctrl_H attempts to lock mutex 0x0042 -> blocks (TH_MUTEX)!
            add_ev(base + 230.0, 0, NTO_TRACE_THREAD, TH_MUTEX, 1002, 1, 45, mutex_id)
            # Medium-priority telemetry_M preempts low-priority cal_worker_L on CPU 0!
            add_ev(base + 260.0, 0, NTO_TRACE_THREAD, TH_RUNNING, 1002, 2, 28, 0)
            # telemetry_M burns CPU for pi_delay us while H is starved
            add_ev(base + 260.0 + pi_delay - 180.0, 0, NTO_TRACE_THREAD, TH_READY, 1002, 2, 28, 0)
            # cal_worker_L finally resumes and releases mutex
            add_ev(base + 260.0 + pi_delay - 160.0, 0, NTO_TRACE_THREAD, TH_RUNNING, 1002, 3, 14, 0)
            add_ev(base + 260.0 + pi_delay - 40.0, 0, NTO_TRACE_USER, USER_MUTEX_RELEASE, 1002, 3, 14, mutex_id)
            # lidar_ctrl_H unblocks and runs!
            add_ev(base + 260.0 + pi_delay, 0, NTO_TRACE_THREAD, TH_RUNNING, 1002, 1, 45, 0)
            add_ev(base + 260.0 + pi_delay + 10.0, 0, NTO_TRACE_USER, USER_MUTEX_ACQUIRE, 1002, 1, 45, mutex_id)
            add_ev(base + 260.0 + pi_delay + 55.0, 0, NTO_TRACE_USER, USER_MUTEX_RELEASE, 1002, 1, 45, mutex_id)
            tick_ts = base + 260.0 + pi_delay + 60.0

        add_ev(tick_ts, 0, NTO_TRACE_USER, USER_DEADLINE_TICK, 1002, 1, 45, 5000)

        # IPC MsgSend from lidar_ctrl_H -> sensor_server on channel 1
        ipc_send = tick_ts + 20.0
        rtt_ch1 = (1180.0 if is_pi_cycle else 42.0 + (cycle % 7) * 6.5)
        add_ev(ipc_send, 0, NTO_TRACE_COMM, COMM_SMSG, 1002, 1, 1, 0)
        add_ev(ipc_send + 8.0, 1, NTO_TRACE_THREAD, TH_RUNNING, 1001, 1, 32, 0)
        add_ev(ipc_send + 10.0, 1, NTO_TRACE_COMM, COMM_RMSG, 1001, 1, 1, 0)
        add_ev(ipc_send + rtt_ch1, 0, NTO_TRACE_COMM, COMM_REPLY, 1002, 1, 1, 0)

        # Secondary actuation pulse & command on channel 2
        cmd_send = ipc_send + rtt_ch1 + 45.0
        rtt_ch2 = 28.0 + (cycle % 4) * 5.0
        add_ev(cmd_send, 0, NTO_TRACE_COMM, COMM_SPULSE, 1002, 1, 2, 0x21)
        add_ev(cmd_send + 15.0, 0, NTO_TRACE_COMM, COMM_SMSG, 1002, 1, 2, 0)
        add_ev(cmd_send + 15.0 + rtt_ch2, 0, NTO_TRACE_COMM, COMM_REPLY, 1002, 1, 2, 0)

        # Background telemetry runs cleanly on CPU 1 during non-PI cycles
        if not is_pi_cycle:
            add_ev(base + 1400.0, 1, NTO_TRACE_THREAD, TH_RUNNING, 1002, 2, 28, 0)
            add_ev(base + 2200.0, 1, NTO_TRACE_THREAD, TH_READY, 1002, 2, 28, 0)

    raw_records.sort(key=lambda r: r[0])

    # Pack binary .kev payload
    payload = bytearray()
    txt_lines = [line.split("::", 1)[-1] for line in header_lines if "=" in line]
    txt_lines.append("# QNX 8.0 traceprinter export generated by qnx-pulse")

    # Emit initial CONTROLTIME record (time_msb = 0)
    ctrl_hdr = encode_trace_header(NTO_TRACE_CONTROL, NTO_TRACE_CONTROLTIME, 0)
    payload.extend(struct.pack("<IIII", ctrl_hdr, 0, 0, 0))

    cls_names = {NTO_TRACE_THREAD: "THREAD", NTO_TRACE_COMM: "COMM", NTO_TRACE_USER: "USER"}
    user_names = {
        USER_MUTEX_ACQUIRE: "MUTEX_ACQUIRE",
        USER_MUTEX_RELEASE: "MUTEX_RELEASE",
        USER_DEADLINE_TICK: "DEADLINE_TICK",
        USER_MARKER: "USER_MARKER",
    }

    for ts_us, cpu, cls, ev_id, pid, tid, hi_d2, lo_d2 in raw_records:
        cycles = int(round((ts_us / 1_000_000.0) * cycles_per_sec))
        d0 = cycles & 0xFFFFFFFF
        d1 = ((pid & 0xFFFF) << 16) | (tid & 0xFFFF)
        d2 = ((hi_d2 & 0xFFFF) << 16) | (lo_d2 & 0xFFFF)
        hdr = encode_trace_header(cls, ev_id, cpu)
        payload.extend(struct.pack("<IIII", hdr, d0, d1, d2))

        if cls == NTO_TRACE_THREAD:
            ev_name = THREAD_STATE_NAMES.get(ev_id, f"TH_{ev_id}")
            txt_lines.append(
                f"t:{ts_us:.2f}us CPU:{cpu:02d} THREAD {ev_name} pid:{pid} tid:{tid} prio:{hi_d2} extra:{lo_d2}"
            )
        elif cls == NTO_TRACE_COMM:
            ev_name = COMM_EVENT_NAMES.get(ev_id, f"COMM_{ev_id}")
            txt_lines.append(
                f"t:{ts_us:.2f}us CPU:{cpu:02d} COMM {ev_name} pid:{pid} tid:{tid} chid:{hi_d2} extra:{lo_d2}"
            )
        else:
            ev_name = user_names.get(ev_id, f"USER_{ev_id}")
            txt_lines.append(
                f"t:{ts_us:.2f}us CPU:{cpu:02d} USER {ev_name} pid:{pid} tid:{tid} prio:{hi_d2} extra:{lo_d2}"
            )

    out_kev = Path(out_kev_path)
    out_kev.parent.mkdir(parents=True, exist_ok=True)
    out_kev.write_bytes(header_bytes + bytes(payload))

    result_paths = {"kev": str(out_kev)}

    if out_txt_path is not None:
        out_txt = Path(out_txt_path)
        out_txt.parent.mkdir(parents=True, exist_ok=True)
        out_txt.write_text("\n".join(txt_lines) + "\n", encoding="utf-8")
        result_paths["traceprinter_txt"] = str(out_txt)

    if out_slog2_path is not None:
        slog_lines = [
            "Dec 09 01:00:00.000 sensor_hub.1001             5   100 QNX 8.0 sensor_server initialized chid=1 name=/dev/name/local/qnx_pulse/sensor_hub",
            "Dec 09 01:00:00.002 io_sock.412                 5   200 io-sock FreeBSD stack attached vtnet0 link UP 1000Mbps",
            "Dec 09 01:00:00.005 lidar_ctrl.1002             5   101 SCHED_FIFO control loop started prio=45 period=5000us",
            "Dec 09 01:00:00.015 sensor_hub.1001             6   102 Calibration frame synced samples=32",
            "Dec 09 01:00:00.036 lidar_ctrl.1002             3   301 Mutex 0x0042 contention detected wait_us=2850 prio_inherit=OFF",
            "Dec 09 01:00:00.038 lidar_ctrl.1002             2   302 IPC MsgSend chid=1 exceeded budget rtt_us=1180 budget_us=250",
            "Dec 09 01:00:00.038 lidar_ctrl.1002             2   303 Periodic deadline overrun cycle=7 delta_us=7890 nominal_us=5000",
            "Dec 09 01:00:00.045 telemetry_M.1002            4   210 Telemetry ring buffer flush pages=16 dropped=0",
            "Dec 09 01:00:00.060 sensor_hub.1001             5   104 Health heartbeat OK active_clients=2",
            "Dec 09 01:00:00.081 lidar_ctrl.1002             3   301 Mutex 0x0042 contention detected wait_us=2180 prio_inherit=OFF",
            "Dec 09 01:00:00.083 lidar_ctrl.1002             2   302 IPC MsgSend chid=1 exceeded budget rtt_us=1180 budget_us=250",
            "Dec 09 01:00:00.083 lidar_ctrl.1002             1   304 Safety watchdog warning: 2 consecutive deadline violations in 100ms window",
            "Dec 09 01:00:00.095 sensor_hub.1001             5   105 Recovered nominal IPC latency p50=55us",
            "Dec 09 01:00:00.115 tracelogger.808             5   900 Ring buffer flushed cleanly to /tmp/qnx8_sensor_capture.kev",
        ]
        out_slog = Path(out_slog2_path)
        out_slog.parent.mkdir(parents=True, exist_ok=True)
        out_slog.write_text("\n".join(slog_lines) + "\n", encoding="utf-8")
        result_paths["slog2"] = str(out_slog)

    return result_paths
