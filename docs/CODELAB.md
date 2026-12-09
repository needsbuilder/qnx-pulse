# QNX 8.0 Real-Time IPC, Priority Inversion and IFS Hardening Codelab

Interactive web version (GitHub Pages): `https://needsbuilder.github.io/qnx-pulse/`

- **Duration**: ~20 minutes
- **Target**: QNX SDP 8.0 (`aarch64le`, QEMU `virt-7.2`, Raspberry Pi 4)
- **Host**: macOS, Linux, or Windows with Python 3.10+ (zero external runtime dependencies)

---

## Step 1: Overview and QNX 8.0 Architecture

QNX Neutrino 8.0 combines a preemptive microkernel (`procnto-smp-instr`), synchronous message passing (`MsgSend` / `MsgReceive` / `MsgReply`), asynchronous pulses (`MsgSendPulse`), structured system logging (`slogger2`), and deterministic Image Filesystems (`mkifs`).

In this Codelab you will:
1. Verify a genuine QNX 8.0 C11 target project and `qcc` cross-compilation toolchain.
2. Catch 14 security and QNX 8.0 compatibility defects in a flawed `mkifs` `.build` file and harden it to 100/100.
3. Parse binary `tracelogger` `.kev` captures on your host machine to detect priority inversion windows and IPC latency spikes.
4. Apply `PTHREAD_PRIO_INHERIT` to eliminate unbounded priority inversion.
5. Correlate `slog2info` warnings with kernel trace anomalies inside a standalone HTML5/SVG dashboard.

---

## Step 2: Install QNX Pulse and Verify Target Readiness

```bash
git clone https://github.com/needsbuilder/qnx-pulse.git
cd qnx-pulse
python3 -m pip install -e .

qnx-pulse --version
qnx-pulse verify-target --target-dir target/qnx8_sensor_hub
python3 -m unittest discover -s tests -v
```

`verify-target` checks all 15 QNX 8.0 Neutrino C API symbols, verifies the `cmake/qnx8-aarch64le.cmake` `qcc` toolchain, checks the `qemu-system-aarch64 -M virt-7.2,gic-version=2` boot script, and audits both the flawed and hardened IFS buildfiles.

---

## Step 3: Build the QNX 8.0 Neutrino IPC Sensor Hub

Inspect `target/qnx8_sensor_hub/src/sensor_server.c` and `src/sensor_client.c`.
The server binds `/dev/name/local/qnx_pulse/sensor_hub` via `name_attach()`, distinguishes pulses (`rcvid == 0`) from synchronous client messages (`rcvid > 0`), and logs diagnostics via `slog2f()`.

Cross-compile with QNX SDP 8.0:

```bash
source $QNX_SDP_ROOT/qnxsdp-env.sh
cd target/qnx8_sensor_hub
cmake -B build-aarch64le -DCMAKE_TOOLCHAIN_FILE=cmake/qnx8-aarch64le.cmake
cmake --build build-aarch64le
mkdir -p build
mkifs -v images/qnx8-qemu-aarch64.build build/qnx8-qemu-aarch64.ifs
./scripts/run_qemu_aarch64.sh build/qnx8-qemu-aarch64.ifs
```

---

## Step 4: Audit and Harden QNX 8.0 mkifs Buildfiles

Run the static analyzer against the flawed buildfile and export SARIF 2.1.0 for CI code scanning:

```bash
qnx-pulse lint-ifs samples/bad_example.build
qnx-pulse lint-ifs samples/bad_example.build --format sarif --out ifs_audit.sarif
qnx-pulse lint-ifs samples/bad_example.build --format markdown --out ifs_audit.md
```

Key QNX 8.0 rules caught automatically:
- `QNX-IFS-001`: Non-instrumented `procnto-smp` instead of `procnto-smp-instr`.
- `QNX-IFS-002` / `QNX-IFS-003`: World-writable (`perms=0777`) and SUID (`perms=4755`) permissions.
- `QNX-IFS-004` / `QNX-IFS-005`: Drivers launched before `slogger2` and missing `waitfor` barriers.
- `QNX-IFS-007`: Application services running as root (`uid=0`) without `on -u 1000:1000`.
- `QNX-IFS-008`: Legacy QNX 7.1 `io-pkt-v6-hc` instead of QNX 8.0 `io-sock`.
- `QNX-IFS-009`: Unauthenticated `qconn` remote debug daemon left enabled.
- `QNX-IFS-012`: Unbounded `tracelogger` command lacking `-s` / `-n` / `-M` limits.

Verify the hardened buildfile passes cleanly:

```bash
qnx-pulse lint-ifs samples/hardened.build
# Score: 100/100 (Grade A+) | Status: PASS
```

---

## Step 5: Capture and Parse Binary .kev Kernel Traces

On target, `tracelogger -s 10 -n 64 -f /tmp/qnx8_sensor_capture.kev` records 16-byte `struct traceevent` entries after an ASCII `TRACE_HEADER_BEGIN .. TRACE_HEADER_END` header.

Analyze the sample binary `.kev` capture directly on your host:

```bash
qnx-pulse demo-fixtures --out-dir samples
qnx-pulse analyze-kev samples/qnx8_sensor_capture.kev
qnx-pulse analyze-kev samples/qnx8_sensor_capture.txt --format json
```

Both binary `.kev` and `traceprinter` text inputs produce identical metrics:
- Channel 1 (`/dev/name/local/qnx_pulse/sensor_hub`): median RTT ~61 us, max spike 1,180 us (2 spikes).
- 2 CRITICAL priority inversion windows (2,810 us and 2,140 us medium-priority preemption windows; total mutex wait 2,850 us and 2,180 us in `slog2info`).
- 2 missed periodic deadlines on the 5.0 ms `lidar_ctrl_H` loop.

---

## Step 6: Fix Priority Inversion with `PTHREAD_PRIO_INHERIT`

Inspect `target/qnx8_sensor_hub/src/priority_inversion_demo.c`.
When `g_cal_mutex` uses `PTHREAD_PRIO_NONE`, medium-priority `telemetry_M (P28)` preempts low-priority `cal_worker_L (P14)` while high-priority `lidar_ctrl_H (P45)` is blocked in `THMUTEX`.

Fix by enabling priority inheritance:

```c
pthread_mutexattr_t mattr;
pthread_mutexattr_init(&mattr);
pthread_mutexattr_setprotocol(&mattr, PTHREAD_PRIO_INHERIT);
pthread_mutex_init(&g_cal_mutex, &mattr);
```

Run `priority_inversion_demo --prio-inherit` on QNX 8.0 to confirm `cal_worker_L` inherits priority 45 while holding the mutex, preventing preemption by `telemetry_M`.

---

## Step 7: Correlate slog2info Logs and Launch the Interactive Dashboard

Correlate `slog2info` warnings and errors with `.kev` trace windows, then generate the standalone HTML5/SVG report:

```bash
qnx-pulse analyze-slog2 samples/slog2info.log --kev samples/qnx8_sensor_capture.kev
qnx-pulse report \
  --kev samples/qnx8_sensor_capture.kev \
  --slog2 samples/slog2info.log \
  --ifs samples/hardened.build \
  --out report.html
qnx-pulse serve --report report.html --port 8765
```

Open `http://127.0.0.1:8765/report.html` to inspect the interactive Neutrino Gantt timeline, red priority inversion bands, IPC latency stems, IFS scorecard, and filterable `slog2info` log table.
