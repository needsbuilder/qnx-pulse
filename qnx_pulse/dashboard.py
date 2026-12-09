"""Self-contained HTML5/SVG interactive telemetry dashboard and local HTTP server for QNX Pulse."""

from __future__ import annotations

import html
import http.server
import json
import socketserver
from pathlib import Path
from typing import Any


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _render_gantt_svg(kev: dict[str, Any]) -> str:
    slices = kev.get("timeline_slices", [])
    pi_windows = kev.get("priority_inversions", [])
    duration_us = max(1.0, float(kev.get("duration_us", 1.0)))

    # Order unique threads by max_priority descending
    threads_meta = kev.get("threads", {})
    thread_names = sorted(
        threads_meta.keys(),
        key=lambda k: (-int(threads_meta[k].get("max_priority", 0)), k),
    )
    if not thread_names:
        return '<svg viewBox="0 0 960 120" class="chart-svg"><text x="20" y="60" fill="#94A3B8">No thread slices recorded.</text></svg>'

    width = 1100
    left_pad = 210
    right_pad = 24
    top_pad = 32
    row_h = 34
    plot_w = width - left_pad - right_pad
    height = top_pad + len(thread_names) * row_h + 38

    palette = [
        "#06B6D4",  # cyan (high prio)
        "#3B82F6",  # blue (server)
        "#F59E0B",  # amber (medium preemptor)
        "#10B981",  # emerald (low worker)
        "#8B5CF6",
        "#EC4899",
    ]
    color_map = {name: palette[i % len(palette)] for i, name in enumerate(thread_names)}
    row_idx = {name: i for i, name in enumerate(thread_names)}

    parts: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" aria-label="QNX Neutrino Thread and Priority Inversion Timeline">',
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="#0D1320" rx="8"/>',
    ]

    # Grid lines (6 vertical ticks)
    for i in range(7):
        frac = i / 6.0
        x = left_pad + frac * plot_w
        t_ms = (duration_us * frac) / 1000.0
        parts.append(
            f'<line x1="{x:.1f}" y1="{top_pad - 6}" x2="{x:.1f}" y2="{height - 26}" stroke="#1E293B" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{x:.1f}" y="{height - 8}" fill="#64748B" font-size="11" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" text-anchor="middle">{t_ms:.1f} ms</text>'
        )

    # Priority inversion highlight bands across all rows
    for pi in pi_windows:
        x1 = left_pad + (float(pi["start_us"]) / duration_us) * plot_w
        x2 = left_pad + (float(pi["end_us"]) / duration_us) * plot_w
        w = max(4.0, x2 - x1)
        parts.append(
            f'<rect x="{x1:.1f}" y="{top_pad - 8}" width="{w:.1f}" height="{len(thread_names) * row_h + 6}" '
            f'fill="rgba(239,68,68,0.18)" stroke="#EF4444" stroke-width="1" stroke-dasharray="3,2">'
            f'<title>Priority Inversion #{pi["window_id"]}: {pi["duration_us"]} us ({_esc(pi["high_thread"])} blocked on {_esc(pi["mutex_or_channel"])})</title>'
            f"</rect>"
        )
        parts.append(
            f'<text x="{x1 + w / 2:.1f}" y="{top_pad - 13}" fill="#F87171" font-size="10.5" font-weight="600" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,monospace" text-anchor="middle">PI#{pi["window_id"]} ({pi["duration_us"]:.0f}us)</text>'
        )

    # Row labels & horizontal guides
    for name, idx in row_idx.items():
        y = top_pad + idx * row_h
        prio = threads_meta[name].get("max_priority", 0)
        parts.append(
            f'<line x1="{left_pad}" y1="{y + row_h}" x2="{width - right_pad}" y2="{y + row_h}" stroke="#162033" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="14" y="{y + 21}" fill="#E2E8F0" font-size="11.5" font-family="ui-monospace,SFMono-Regular,Menlo,monospace">{_esc(name[:24])}</text>'
        )
        parts.append(
            f'<text x="{left_pad - 10}" y="{y + 21}" fill="#94A3B8" font-size="10.5" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" text-anchor="end">P{prio}</text>'
        )

    # Thread execution slices
    for sl in slices:
        tname = sl["thread"]
        if tname not in row_idx:
            continue
        idx = row_idx[tname]
        y = top_pad + idx * row_h + 7
        x = left_pad + (float(sl["start_us"]) / duration_us) * plot_w
        w = max(2.2, (float(sl["duration_us"]) / duration_us) * plot_w)
        col = color_map[tname]
        parts.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{row_h - 14}" fill="{col}" rx="2.5" opacity="0.9">'
            f'<title>{_esc(tname)} | CPU {sl["cpu"]} | P{sl["priority"]} | {sl["start_us"]:.1f}..{sl["end_us"]:.1f} us ({sl["duration_us"]:.1f} us)</title>'
            f"</rect>"
        )

    parts.append("</svg>")
    return "\n".join(parts)


def _render_ipc_latency_svg(kev: dict[str, Any]) -> str:
    samples = kev.get("ipc_samples", [])
    duration_us = max(1.0, float(kev.get("duration_us", 1.0)))
    if not samples:
        return '<svg viewBox="0 0 960 180" class="chart-svg"><text x="20" y="90" fill="#94A3B8">No IPC MsgSend/Reply samples found.</text></svg>'

    width = 1100
    height = 220
    left_pad = 64
    right_pad = 24
    top_pad = 24
    bottom_pad = 34
    plot_w = width - left_pad - right_pad
    plot_h = height - top_pad - bottom_pad
    max_rtt = max(200.0, max(float(s["rtt_us"]) for s in samples) * 1.15)

    parts: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" aria-label="QNX IPC MsgSend to MsgReply Round Trip Latency">',
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="#0D1320" rx="8"/>',
    ]

    # Y-axis grid
    for i in range(5):
        frac = i / 4.0
        y = top_pad + plot_h - frac * plot_h
        val = max_rtt * frac
        parts.append(f'<line x1="{left_pad}" y1="{y:.1f}" x2="{width - right_pad}" y2="{y:.1f}" stroke="#1E293B" stroke-width="1"/>')
        parts.append(
            f'<text x="{left_pad - 8}" y="{y + 4:.1f}" fill="#64748B" font-size="10.5" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" text-anchor="end">{val:.0f}us</text>'
        )

    # Budget reference line (250 us)
    budget = 250.0
    if budget < max_rtt:
        by = top_pad + plot_h - (budget / max_rtt) * plot_h
        parts.append(
            f'<line x1="{left_pad}" y1="{by:.1f}" x2="{width - right_pad}" y2="{by:.1f}" stroke="#F59E0B" stroke-width="1" stroke-dasharray="4,3"/>'
        )
        parts.append(
            f'<text x="{width - right_pad - 4}" y="{by - 5:.1f}" fill="#F59E0B" font-size="10" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" text-anchor="end">RT Budget: 250 us</text>'
        )

    # Bars / stems for each IPC sample
    for s in samples:
        x = left_pad + (float(s["timestamp_us"]) / duration_us) * plot_w
        rtt = float(s["rtt_us"])
        y = top_pad + plot_h - (rtt / max_rtt) * plot_h
        is_spike = rtt > budget
        col = "#EF4444" if is_spike else ("#06B6D4" if s["channel_id"] == 1 else "#10B981")
        parts.append(
            f'<line x1="{x:.1f}" y1="{top_pad + plot_h:.1f}" x2="{x:.1f}" y2="{y:.1f}" stroke="{col}" stroke-width="3" opacity="0.85">'
            f'<title>ch{s["channel_id"]} ({_esc(s["channel_name"])}) | t={s["timestamp_us"]/1000:.2f} ms | RTT={rtt:.1f} us</title>'
            f"</line>"
        )
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{3.8 if is_spike else 2.5}" fill="{col}"/>')

    # X ticks
    for i in range(7):
        frac = i / 6.0
        x = left_pad + frac * plot_w
        t_ms = (duration_us * frac) / 1000.0
        parts.append(
            f'<text x="{x:.1f}" y="{height - 10}" fill="#64748B" font-size="11" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" text-anchor="middle">{t_ms:.1f} ms</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def render_dashboard_html(
    kev_data: dict[str, Any],
    slog2_data: dict[str, Any] | None = None,
    ifs_data: dict[str, Any] | None = None,
    title: str = "QNX Pulse 8.0 Telemetry Report",
) -> str:
    """Build a standalone, zero-CDN HTML5 interactive telemetry dashboard."""
    header = kev_data.get("header", {})
    sys_release = header.get("TRACE_SYS_RELEASE", "8.0.0")
    machine = header.get("TRACE_MACHINE", "aarch64le")
    nodename = header.get("TRACE_NODENAME", "qnx8-target")
    cycles_mhz = float(kev_data.get("cycles_per_sec", 62_500_000)) / 1_000_000.0
    total_events = int(kev_data.get("total_events", 0))
    duration_ms = float(kev_data.get("duration_us", 0.0)) / 1000.0

    channels = kev_data.get("channel_stats", [])
    primary_p50 = channels[0]["p50_us"] if channels else 0.0
    primary_p99 = channels[0]["p99_us"] if channels else 0.0
    primary_max = channels[0]["max_us"] if channels else 0.0
    pi_list = kev_data.get("priority_inversions", [])
    deadlines = kev_data.get("deadline_reports", [])
    total_missed = sum(int(d["missed_deadlines"]) for d in deadlines)

    ifs_score_str = f"{ifs_data['score']}/100 ({ifs_data['grade']})" if ifs_data else "N/A"
    ifs_badge_cls = (
        "badge-ok" if (ifs_data and ifs_data["passed"]) else ("badge-err" if ifs_data else "badge-muted")
    )

    gantt_svg = _render_gantt_svg(kev_data)
    ipc_svg = _render_ipc_latency_svg(kev_data)

    # Channel stats rows
    ch_rows = []
    for c in channels:
        ch_rows.append(
            f"<tr>"
            f"<td class='mono'>ch{c['channel_id']}</td>"
            f"<td class='mono'>{_esc(c['channel_name'])}</td>"
            f"<td class='num'>{c['sample_count']}</td>"
            f"<td class='num'>{c['pulse_count']}</td>"
            f"<td class='num'>{c['p50_us']:.1f} us</td>"
            f"<td class='num'>{c['p95_us']:.1f} us</td>"
            f"<td class='num'>{c['p99_us']:.1f} us</td>"
            f"<td class='num {'text-err' if c['max_us'] > 400 else ''}'>{c['max_us']:.1f} us</td>"
            f"<td class='num'>{c['spike_count']}</td>"
            f"</tr>"
        )

    # Priority inversion cards
    pi_html_parts = []
    if not pi_list:
        pi_html_parts.append('<div class="empty-ok">Zero priority inversion windows detected in this trace.</div>')
    else:
        for pi in pi_list:
            pi_html_parts.append(
                f"""
                <div class="pi-card">
                  <div class="pi-card-head">
                    <span class="badge badge-err">PI#{pi['window_id']} {pi['severity']}</span>
                    <span class="mono">t = {pi['start_us']/1000:.2f} .. {pi['end_us']/1000:.2f} ms</span>
                    <span class="pi-dur">{pi['duration_us']:.0f} us blocked</span>
                  </div>
                  <div class="pi-chain">
                    <div><span class="label">High (Blocked)</span><span class="mono">{_esc(pi['high_thread'])} (P{pi['high_prio']})</span></div>
                    <div><span class="label">Resource</span><span class="mono">{_esc(pi['mutex_or_channel'])} on CPU {pi['cpu']}</span></div>
                    <div><span class="label">Low (Holder)</span><span class="mono">{_esc(pi['low_holder_thread'])} (P{pi['low_prio']})</span></div>
                    <div><span class="label">Medium (Preemptor)</span><span class="mono text-warn">{_esc(pi['medium_preemptor_thread'])} (P{pi['medium_prio']})</span></div>
                  </div>
                  <div class="pi-fix">Fix: {_esc(pi['recommendation'])}</div>
                </div>
                """
            )

    # IFS section
    ifs_section = ""
    if ifs_data:
        ifs_rows = []
        for f in ifs_data.get("findings", []):
            sev_cls = "badge-err" if f["severity"] == "error" else ("badge-warn" if f["severity"] == "warning" else "badge-info")
            ifs_rows.append(
                f"<tr>"
                f"<td class='mono'>{_esc(f['rule_id'])}</td>"
                f"<td><span class='badge {sev_cls}'>{_esc(f['severity'].upper())}</span></td>"
                f"<td class='num'>{f['line']}</td>"
                f"<td><strong>{_esc(f['title'])}</strong><div class='sub'>{_esc(f['message'])}</div></td>"
                f"<td class='sub'>{_esc(f['remediation'])}</td>"
                f"</tr>"
            )
        ifs_body = (
            "<table><thead><tr><th>Rule</th><th>Severity</th><th>Line</th><th>Finding</th><th>Remediation</th></tr></thead>"
            f"<tbody>{''.join(ifs_rows)}</tbody></table>"
            if ifs_rows
            else '<div class="empty-ok">Hardened QNX 8.0 IFS buildfile passed all 12 security, determinism, and observability checks (100/100).</div>'
        )
        ifs_section = f"""
        <section class="panel">
          <div class="panel-head">
            <div>
              <h2>QNX 8.0 mkifs Buildfile Security and Determinism Audit</h2>
              <p class="muted">Source: <span class="mono">{_esc(Path(ifs_data['source_path']).name)}</span> | Arch: <span class="mono">{_esc(ifs_data['model_stats'].get('virtual_arch') or 'unspecified')}</span></p>
            </div>
            <span class="badge {ifs_badge_cls}">Score {ifs_data['score']}/100 ({_esc(ifs_data['grade'])})</span>
          </div>
          {ifs_body}
        </section>
        """

    # slog2 section
    slog2_section = ""
    if slog2_data:
        corr_cards = []
        for c in slog2_data.get("correlations", []):
            corr_cards.append(
                f"<div class='corr-item'>"
                f"<span class='badge badge-warn'>{_esc(c['correlated_event_type'])}</span>"
                f"<span class='mono'>+{c['slog_rel_ms']:.1f}ms (dt={c['delta_ms']:.2f}ms)</span>"
                f"<span class='corr-msg'>{_esc(c['buffer_name'])}: {_esc(c['message'])}</span>"
                f"<span class='sub'>{_esc(c['detail'])}</span>"
                f"</div>"
            )
        entries_json = json.dumps(slog2_data.get("entries", [])).replace("</", "<\\/")
        slog2_section = f"""
        <section class="panel">
          <div class="panel-head">
            <div>
              <h2>QNX slog2info Telemetry and Trace Correlation</h2>
              <p class="muted">{slog2_data['total_entries']} entries across {len(slog2_data.get('buffer_stats', []))} buffers | {len(slog2_data.get('correlations', []))} trace correlations</p>
            </div>
            <div class="filter-bar">
              <select id="sevFilter" aria-label="Filter by slog2 severity">
                <option value="ALL">All Severities</option>
                <option value="1">CRITICAL (1)</option>
                <option value="2">ERROR (2)</option>
                <option value="3">WARNING (3)</option>
                <option value="5">INFO (5)</option>
              </select>
              <input id="slogSearch" type="search" placeholder="Filter buffer or message..." aria-label="Filter slog2 messages"/>
            </div>
          </div>
          {('<div class="corr-list">' + ''.join(corr_cards) + '</div>') if corr_cards else ''}
          <div class="table-wrap">
            <table>
              <thead><tr><th>Rel ms</th><th>Buffer.PID</th><th>Severity</th><th>Code</th><th>Message</th></tr></thead>
              <tbody id="slogBody"></tbody>
            </table>
          </div>
        </section>
        <script>
        (function() {{
          const entries = {entries_json};
          const tbody = document.getElementById('slogBody');
          const sevSel = document.getElementById('sevFilter');
          const searchInp = document.getElementById('slogSearch');
          function badgeCls(sev) {{
            if (sev <= 2) return 'badge-err';
            if (sev === 3) return 'badge-warn';
            if (sev === 4) return 'badge-info';
            return 'badge-muted';
          }}
          function render() {{
            const sevVal = sevSel.value;
            const q = (searchInp.value || '').toLowerCase();
            const filtered = entries.filter(e => {{
              if (sevVal !== 'ALL' && String(e.severity_num) !== sevVal) return false;
              if (q && !(e.buffer_name.toLowerCase().includes(q) || e.message.toLowerCase().includes(q))) return false;
              return true;
            }});
            tbody.innerHTML = filtered.map(e => `
              <tr>
                <td class="mono num">${{e.rel_ms.toFixed(1)}}</td>
                <td class="mono">${{String(e.buffer_name).replace(/</g,'&lt;')}}.${{e.pid}}</td>
                <td><span class="badge ${{badgeCls(e.severity_num)}}">${{e.severity_name}}</span></td>
                <td class="mono num">${{e.code}}</td>
                <td>${{e.message.replace(/</g,'&lt;')}}</td>
              </tr>
            `).join('');
          }}
          sevSel.addEventListener('change', render);
          searchInp.addEventListener('input', render);
          render();
        }})();
        </script>
        """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>{_esc(title)}</title>
  <style>
    :root {{
      --bg: #0B0F17;
      --surface: #121826;
      --surface-2: #0D1320;
      --border: #1F2A3E;
      --text: #E2E8F0;
      --muted: #94A3B8;
      --cyan: #06B6D4;
      --emerald: #10B981;
      --amber: #F59E0B;
      --red: #EF4444;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      line-height: 1.5;
      padding: 24px 28px 48px;
    }}
    .wrap {{ max-width: 1280px; margin: 0 auto; display: flex; flex-direction: column; gap: 18px; }}
    header.topbar {{
      display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
      padding: 16px 20px; background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    }}
    .brand {{ display: flex; align-items: center; gap: 12px; }}
    .brand-dot {{ width: 12px; height: 12px; border-radius: 50%; background: var(--cyan); box-shadow: 0 0 12px var(--cyan); }}
    h1 {{ margin: 0; font-size: 19px; font-weight: 700; letter-spacing: -0.01em; }}
    h2 {{ margin: 0 0 4px; font-size: 15px; font-weight: 600; }}
    .muted {{ color: var(--muted); font-size: 12.5px; margin: 0; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; }}
    .meta-pills {{ display: flex; gap: 8px; flex-wrap: wrap; }}
    .pill {{
      background: var(--surface-2); border: 1px solid var(--border); padding: 4px 10px;
      border-radius: 6px; font-size: 12px; color: #CBD5E1;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }}
    .kpi-grid {{ display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 14px; }}
    .kpi {{
      background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
    }}
    .kpi-label {{ font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi-val {{ font-size: 24px; font-weight: 700; margin: 6px 0 2px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    .kpi-sub {{ font-size: 11.5px; color: var(--muted); }}
    .panel {{
      background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px;
    }}
    .panel-head {{
      display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 14px; flex-wrap: wrap;
    }}
    .chart-svg {{ width: 100%; height: auto; display: block; }}
    .badge {{
      display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }}
    .badge-err {{ background: rgba(239,68,68,0.16); color: #FCA5A5; border: 1px solid rgba(239,68,68,0.35); }}
    .badge-warn {{ background: rgba(245,158,11,0.16); color: #FCD34D; border: 1px solid rgba(245,158,11,0.35); }}
    .badge-ok {{ background: rgba(16,185,129,0.16); color: #6EE7B7; border: 1px solid rgba(16,185,129,0.35); }}
    .badge-info {{ background: rgba(6,182,212,0.16); color: #67E8F9; border: 1px solid rgba(6,182,212,0.35); }}
    .badge-muted {{ background: #1E293B; color: #94A3B8; border: 1px solid #334155; }}
    .text-err {{ color: #FCA5A5; }}
    .text-warn {{ color: #FCD34D; }}
    .text-ok {{ color: #6EE7B7; }}
    .text-cyan {{ color: #67E8F9; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
    th, td {{ padding: 9px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
    th {{ color: var(--muted); font-weight: 600; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.03em; }}
    td.num, th.num {{ text-align: right; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    .sub {{ font-size: 11.5px; color: var(--muted); margin-top: 2px; }}
    .pi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 12px; }}
    .pi-card {{
      background: var(--surface-2); border: 1px solid rgba(239,68,68,0.32); border-radius: 8px; padding: 14px;
    }}
    .pi-card-head {{ display: flex; align-items: center; gap: 10px; margin-bottom: 10px; flex-wrap: wrap; }}
    .pi-dur {{ margin-left: auto; font-weight: 700; color: #FCA5A5; font-family: ui-monospace, monospace; font-size: 13px; }}
    .pi-chain {{ display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 10px; }}
    .pi-chain .label {{ display: block; font-size: 10.5px; color: var(--muted); text-transform: uppercase; }}
    .pi-fix {{
      font-size: 12px; color: #A7F3D0; background: rgba(16,185,129,0.08);
      border: 1px solid rgba(16,185,129,0.25); padding: 7px 10px; border-radius: 6px;
    }}
    .empty-ok {{
      padding: 14px; border-radius: 8px; background: rgba(16,185,129,0.1);
      border: 1px solid rgba(16,185,129,0.3); color: #6EE7B7; font-size: 13px;
    }}
    .filter-bar {{ display: flex; gap: 8px; }}
    select, input[type="search"] {{
      background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
      border-radius: 6px; padding: 6px 10px; font-size: 12.5px;
    }}
    .corr-list {{ display: flex; flex-direction: column; gap: 8px; margin-bottom: 14px; }}
    .corr-item {{
      display: flex; flex-wrap: wrap; align-items: center; gap: 10px; padding: 9px 12px;
      background: rgba(245,158,11,0.07); border: 1px solid rgba(245,158,11,0.25); border-radius: 7px; font-size: 12px;
    }}
    .corr-msg {{ font-weight: 600; color: var(--text); }}
    footer {{ text-align: center; color: var(--muted); font-size: 12px; padding-top: 8px; }}
    @media (max-width: 960px) {{ .kpi-grid {{ grid-template-columns: repeat(2, 1fr); }} }}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div class="brand">
        <div class="brand-dot"></div>
        <div>
          <h1>{_esc(title)}</h1>
          <p class="muted">Cross-platform QNX Neutrino 8.0 real-time observability report (zero external CDN)</p>
        </div>
      </div>
      <div class="meta-pills">
        <span class="pill">QNX {_esc(sys_release)}</span>
        <span class="pill">{_esc(machine)}</span>
        <span class="pill">{_esc(nodename)}</span>
        <span class="pill">{cycles_mhz:.1f} MHz Timer</span>
        <span class="pill">{kev_data.get('cpu_count', 1)} CPUs</span>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Trace Events</div>
        <div class="kpi-val text-cyan">{total_events}</div>
        <div class="kpi-sub">Span {duration_ms:.1f} ms ({_esc(kev_data.get('format_detected'))})</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">IPC p50 / p99 RTT</div>
        <div class="kpi-val">{primary_p50:.0f} / {primary_p99:.0f} us</div>
        <div class="kpi-sub">Max spike {primary_max:.0f} us across {len(channels)} channels</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Priority Inversions</div>
        <div class="kpi-val {'text-err' if pi_list else 'text-ok'}">{len(pi_list)}</div>
        <div class="kpi-sub">{'Mutex PTHREAD_PRIO_INHERIT required' if pi_list else 'Clean FIFO scheduling'}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Missed Deadlines</div>
        <div class="kpi-val {'text-warn' if total_missed else 'text-ok'}">{total_missed}</div>
        <div class="kpi-sub">Periodic 5.0 ms control loop</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">IFS Audit Score</div>
        <div class="kpi-val {'text-ok' if (ifs_data and ifs_data['passed']) else 'text-err' if ifs_data else ''}">{_esc(ifs_score_str)}</div>
        <div class="kpi-sub">QNX 8.0 mkifs security linter</div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <div>
          <h2>Neutrino Thread Execution and Priority Inversion Timeline</h2>
          <p class="muted">Hover any slice or red PI band for exact microsecond timestamps and CPU assignment</p>
        </div>
        <span class="badge badge-info">SCHED_FIFO Kernel Trace</span>
      </div>
      {gantt_svg}
    </section>

    <section class="panel">
      <div class="panel-head">
        <div>
          <h2>Priority Inversion Inspector</h2>
          <p class="muted">Detects high-priority threads blocked on a mutex held by low-priority threads while medium-priority threads preempt</p>
        </div>
        <span class="badge {'badge-err' if pi_list else 'badge-ok'}">{len(pi_list)} Episodes Found</span>
      </div>
      <div class="pi-grid">{''.join(pi_html_parts)}</div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <div>
          <h2>IPC Channel Round-Trip Latency (MsgSend to MsgReply)</h2>
          <p class="muted">Real-time budget threshold set at 250 us; spikes correlate directly with mutex priority inversion windows</p>
        </div>
      </div>
      {ipc_svg}
      <div style="margin-top: 14px;">
        <table>
          <thead>
            <tr><th>Channel</th><th>Namespace Path</th><th class="num">Msgs</th><th class="num">Pulses</th><th class="num">p50</th><th class="num">p95</th><th class="num">p99</th><th class="num">Max</th><th class="num">Spikes</th></tr>
          </thead>
          <tbody>{''.join(ch_rows)}</tbody>
        </table>
      </div>
    </section>

    {ifs_section}
    {slog2_section}

    <footer>Generated by QNX Pulse v0.1.0 | Open-source MIT host tooling for QNX SDP 8.0</footer>
  </div>
</body>
</html>
"""


def serve_report(report_path: str | Path, host: str = "127.0.0.1", port: int = 8765) -> None:
    """Serve a generated HTML report directory on a local HTTP server."""
    target = Path(report_path).resolve()
    directory = target.parent if target.is_file() else target
    filename = target.name if target.is_file() else "index.html"

    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, directory=str(directory), **kwargs)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    with socketserver.TCPServer((host, port), QuietHandler) as httpd:
        print(f"QNX Pulse dashboard serving at http://{host}:{port}/{filename}")
        print("Press Ctrl+C to stop.")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped QNX Pulse server.")
