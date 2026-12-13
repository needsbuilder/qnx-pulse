#!/usr/bin/env bash
# Deterministic QEMU aarch64 boot recipe for QNX SDP 8.0 IFS image.
# Works on macOS (Apple Silicon / Intel) and Linux hosts with qemu-system-aarch64.

set -euo pipefail

IFS_IMAGE="${1:-build/qnx8-qemu-aarch64.ifs}"

if [[ ! -f "${IFS_IMAGE}" ]]; then
  echo "IFS image not found: ${IFS_IMAGE}"
  echo "Build first inside a QNX SDP 8.0 environment:"
  echo "  source \$QNX_SDP_ROOT/qnxsdp-env.sh"
  echo "  cmake -B build-aarch64le -DCMAKE_TOOLCHAIN_FILE=cmake/qnx8-aarch64le.cmake"
  echo "  cmake --build build-aarch64le"
  echo "  mkifs -v images/qnx8-qemu-aarch64.build ${IFS_IMAGE}"
  exit 1
fi

# Set QNX_PULSE_CONSOLE_LOG=path to also save the serial console to a file,
# e.g. QNX_PULSE_CONSOLE_LOG=build/console.log, then run scripts/extract_capture.sh.
if [[ -n "${QNX_PULSE_CONSOLE_LOG:-}" ]]; then
  SERIAL_ARGS=(-chardev "stdio,id=con0,mux=on,logfile=${QNX_PULSE_CONSOLE_LOG}"
               -serial chardev:con0 -mon chardev=con0)
else
  SERIAL_ARGS=(-serial mon:stdio)
fi

exec qemu-system-aarch64 \
  -M virt-7.2,gic-version=2 \
  -cpu cortex-a57 \
  -smp 2 \
  -m 1024M \
  -nographic \
  "${SERIAL_ARGS[@]}" \
  -netdev user,id=net0,hostfwd=tcp::2222-:22 \
  -device virtio-net-pci,netdev=net0 \
  -kernel "${IFS_IMAGE}"
