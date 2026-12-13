# QNX Pulse

**Zero-dependency host observability, real-time IPC trace analyzer, priority-inversion detector, and `mkifs` security linter for QNX SDP 8.0.**

QNX Pulse brings fast, scriptable, CI-ready QNX 8.0 diagnostics to macOS, Linux, and Windows hosts without requiring a heavyweight IDE. Audit `.build` IFS files to SARIF 2.1.0, parse binary `tracelogger` `.kev` captures and `traceprinter` dumps, detect priority inversion windows and IPC latency spikes, correlate `slog2info` logs, and publish standalone HTML5/SVG telemetry dashboards.

- **Interactive 7-Step QNX 8.0 Codelab**: [https://needsbuilder.github.io/qnx-pulse/](https://needsbuilder.github.io/qnx-pulse/) (source in [`docs/index.html`](docs/index.html) and [`docs/CODELAB.md`](docs/CODELAB.md))
- **License**: MIT ([`LICENSE`](LICENSE))

---

## Evidence of QNX 8.0 Engineering

QNX Pulse ships both host tooling and an authentic QNX SDP 8.0 C11 target project built for `aarch64le` QEMU `virt-7.2`:

| Component | Path | QNX 8.0 Specifics Implemented |
| :--- | :--- | :--- |
| **QNX 8.0 IPC Header** | [`target/qnx8_sensor_hub/include/sensor_ipc.h`](target/qnx8_sensor_hub/include/sensor_ipc.h) | `<sys/neutrino.h>`, `<sys/iomsg.h>`, `_IO_MAX`, `_PULSE_CODE_MINAVAIL`, custom pulse & message unions |
| **IPC Sensor Server** | [`target/qnx8_sensor_hub/src/sensor_server.c`](target/qnx8_sensor_hub/src/sensor_server.c) | `name_attach`, `MsgReceive`, `MsgReply`, `MsgError`, `ConnectDetach`, `slog2_register`, `slog2f`, `TraceEvent`, `SCHED_FIFO` |
| **Periodic RT Client** | [`target/qnx8_sensor_hub/src/sensor_client.c`](target/qnx8_sensor_hub/src/sensor_client.c) | `name_open`, `MsgSend`, `MsgSendPulse`, `CLOCK_MONOTONIC` + `TIMER_ABSTIME`, `TraceEvent` budget overrun markers |
| **Priority Inversion Demo** | [`target/qnx8_sensor_hub/src/priority_inversion_demo.c`](target/qnx8_sensor_hub/src/priority_inversion_demo.c) | `ThreadCtl(_NTO_TCTL_RUNMASK)`, 3-thread `SCHED_FIFO` H/M/L reproducer with `PTHREAD_PRIO_NONE` vs `PTHREAD_PRIO_INHERIT` toggle |
| **QNX 8.0 CMake Toolchain** | [`target/qnx8_sensor_hub/cmake/qnx8-aarch64le.cmake`](target/qnx8_sensor_hub/cmake/qnx8-aarch64le.cmake) | `CMAKE_SYSTEM_NAME QNX`, `CMAKE_SYSTEM_VERSION 8.0.0`, `qcc -Vgcc_ntoaarch64le`, `QNX_HOST`/`QNX_TARGET` |
| **IFS Buildfiles** | [`target/qnx8_sensor_hub/images/qnx8-qemu-aarch64.build`](target/qnx8_sensor_hub/images/qnx8-qemu-aarch64.build) & [`bad_example.build`](target/qnx8_sensor_hub/images/bad_example.build) | `procnto-smp-instr`, `slogger2`, `devc-serpl011`, QNX 8.0 `io-sock` (vs legacy `io-pkt`), `waitfor`, `on -u 1000:1000`, `tracelogger` |
| **QEMU Boot & Docker Host** | [`target/qnx8_sensor_hub/scripts/run_qemu_aarch64.sh`](target/qnx8_sensor_hub/scripts/run_qemu_aarch64.sh) & [`Dockerfile.qnx-host`](target/qnx8_sensor_hub/scripts/Dockerfile.qnx-host) | Deterministic `qemu-system-aarch64 -M virt-7.2,gic-version=2` boot script + host container |
| **Binary `.kev` & `slog2` Parsers** | [`qnx_pulse/kev_analyzer.py`](qnx_pulse/kev_analyzer.py), [`slog2_analyzer.py`](qnx_pulse/slog2_analyzer.py), [`ifs_linter.py`](qnx_pulse/ifs_linter.py) | `<sys/trace.h>` ASCII header + 16-byte `traceevent` binary decoding, `traceprinter` parity, `slog2info` severity burst & IPC spike correlation, 12 `mkifs` rules + SARIF 2.1.0 |

---

## Supported Platforms and Toolchain

- **QNX Version**: QNX SDP 8.0 (`QNX 8.0.0`)
- **QNX Targets**: `aarch64le` (QEMU `virt-7.2`, Raspberry Pi 4) and `x86_64`
- **Target Toolchain**: `qcc -Vgcc_ntoaarch64le`, `CMake >= 3.20`, `mkifs`, `qemu-system-aarch64`
- **Host Platforms**: macOS (Apple Silicon / Intel), Linux, Windows (Python `>= 3.10`, zero external pip dependencies)

---

## Quickstart (Host CLI)

```bash
git clone https://github.com/needsbuilder/qnx-pulse.git
cd qnx-pulse
python3 -m pip install -e .

# 1. Verify QNX 8.0 target files, C API coverage, CMake toolchain, and IFS readiness
qnx-pulse verify-target

# 2. Audit a flawed vs hardened QNX 8.0 mkifs .build file (text, JSON, SARIF, or Markdown)
qnx-pulse lint-ifs samples/bad_example.build
qnx-pulse lint-ifs samples/bad_example.build --format sarif --out audit.sarif
qnx-pulse lint-ifs samples/hardened.build

# 3. Parse binary QNX 8.0 tracelogger .kev capture for IPC latency & priority inversions
qnx-pulse analyze-kev samples/qnx8_sensor_capture.kev

# 4. Parse slog2info logs and correlate warnings/errors against .kev trace spikes
qnx-pulse analyze-slog2 samples/slog2info.log --kev samples/qnx8_sensor_capture.kev

# 5. Build and serve a self-contained HTML5/SVG telemetry dashboard (zero external CDN)
qnx-pulse report \
  --kev samples/qnx8_sensor_capture.kev \
  --slog2 samples/slog2info.log \
  --ifs samples/hardened.build \
  --out report.html
qnx-pulse serve --report report.html --port 8765
```

---

## Building and Running the QNX 8.0 Target (QNX SDP 8.0 + QEMU)

```bash
source "$QNX_SDP_ROOT/qnxsdp-env.sh"
cd target/qnx8_sensor_hub
cmake -B build-aarch64le -DCMAKE_TOOLCHAIN_FILE=cmake/qnx8-aarch64le.cmake
cmake --build build-aarch64le
mkdir -p build
mkifs -v images/qnx8-qemu-aarch64.build build/qnx8-qemu-aarch64.ifs
./scripts/run_qemu_aarch64.sh build/qnx8-qemu-aarch64.ifs
```

### Capturing a real on-target trace from QEMU

The IFS image records a 10 s `tracelogger` capture to `/tmp` (backed by `/dev/shmem`) while the sensor services run. To analyze that real capture on the host:

```bash
# Host: boot with the serial console also saved to a file
QNX_PULSE_CONSOLE_LOG=build/console.log ./scripts/run_qemu_aarch64.sh build/qnx8-qemu-aarch64.ifs

# Target shell (after the 10 s capture finishes)
uname -a
pidin | grep sensor
qnx-pulse-dump          # prints traceprinter + slog2info output between markers

# Host: exit QEMU with Ctrl-A X, then pull the dumps out of the console log
./scripts/extract_capture.sh build/console.log build
qnx-pulse analyze-kev build/target_capture.txt
qnx-pulse analyze-slog2 build/target_slog2info.log --kev build/target_capture.txt
```

---

## Running Automated Tests

```bash
python3 -m unittest discover -s tests -v
```

All tests validate binary `.kev` / `traceprinter` parsing parity, priority inversion detection, periodic deadline jitter, `slog2info` correlation, all 12 `mkifs` security/determinism rules, SARIF 2.1.0 output, HTML5 dashboard generation, and QNX 8.0 target integrity.
