#!/usr/bin/env bash
# Pull the on-target traceprinter and slog2info dumps out of a saved QEMU
# serial console log (see QNX_PULSE_CONSOLE_LOG in run_qemu_aarch64.sh).
#
# Usage: ./scripts/extract_capture.sh build/console.log [out_dir]
# Then:  qnx-pulse analyze-kev out_dir/target_capture.txt
#        qnx-pulse analyze-slog2 out_dir/target_slog2info.log --kev out_dir/target_capture.txt

set -euo pipefail

LOG="${1:?usage: extract_capture.sh <console.log> [out_dir]}"
OUT_DIR="${2:-build}"
mkdir -p "${OUT_DIR}"

extract() {
  local begin="$1" end="$2" out="$3"
  tr -d '\r' < "${LOG}" \
    | sed -n "/^=== ${begin} ===\$/,/^=== ${end} ===\$/p" \
    | sed '1d;$d' > "${out}"
  if [[ ! -s "${out}" ]]; then
    echo "No ${begin} section found in ${LOG}. Run qnx-pulse-dump on the target first." >&2
    exit 1
  fi
  echo "Wrote ${out} ($(wc -l < "${out}") lines)"
}

extract QNX_PULSE_TRACE_BEGIN QNX_PULSE_TRACE_END "${OUT_DIR}/target_capture.txt"
extract QNX_PULSE_SLOG2_BEGIN QNX_PULSE_SLOG2_END "${OUT_DIR}/target_slog2info.log"
