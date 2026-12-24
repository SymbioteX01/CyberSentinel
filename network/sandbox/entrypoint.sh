#!/bin/sh
set -eu

# CyberSentinel Edge v2.0 — Packet Sandbox Entrypoint (Skeleton)
# Strictly validates input files inside /spool/in (read-only) and writes only
# inside a per-job subdirectory of /spool/out (separate writable volume).
# Never executes uploaded files.

SPOOL_IN="/spool/in"
SPOOL_OUT="/spool/out"
TIMEOUT_SEC="${CS_SANDBOX_TIMEOUT_SECONDS:-120}"

JOB_ID="${1:-}"
PCAP_NAME="${2:-}"

if [ -z "$JOB_ID" ] || [ -z "$PCAP_NAME" ]; then
  echo '{"status":"error","reason":"usage: entrypoint.sh <job_uuid> <filename.pcap>"}' >&2
  exit 2
fi

# Strictly restrict job ID and filename to safe single-segment tokens
case "$JOB_ID" in
  *[!a-zA-Z0-9_-]* )
    echo '{"status":"error","reason":"invalid_job_id"}' >&2
    exit 2
    ;;
esac

case "$PCAP_NAME" in
  */* | *..* | *[!a-zA-Z0-9._-]* )
    echo '{"status":"error","reason":"invalid_filename"}' >&2
    exit 2
    ;;
  *.pcap | *.pcapng )
    ;;
  * )
    echo '{"status":"error","reason":"unsupported_extension"}' >&2
    exit 2
    ;;
esac

INPUT_PATH="${SPOOL_IN}/${PCAP_NAME}"
if [ ! -f "$INPUT_PATH" ] || [ -L "$INPUT_PATH" ]; then
  echo '{"status":"error","reason":"input_missing_or_symlink"}' >&2
  exit 3
fi

OUT_DIR="${SPOOL_OUT}/${JOB_ID}"
mkdir -p "$OUT_DIR"
chmod 0750 "$OUT_DIR"

# Phase 1 skeleton: Zeek & Suricata binaries are wired in Issue #9.
# Always invoke external parsers via bounded timeout:
#   timeout --kill-after=10s "$TIMEOUT_SEC" zeek -C -r "$INPUT_PATH" ...
#   timeout --kill-after=10s "$TIMEOUT_SEC" suricata -r "$INPUT_PATH" -l "$OUT_DIR" ...
if ! command -v zeek >/dev/null 2>&1 || ! command -v suricata >/dev/null 2>&1; then
  jq -n \
    --arg job_id "$JOB_ID" \
    --arg input "$PCAP_NAME" \
    --arg timeout_sec "$TIMEOUT_SEC" \
    '{status:"sandbox_skeleton_ready", job_id:$job_id, input:$input, timeout_seconds:($timeout_sec|tonumber), message:"Zeek/Suricata installation scheduled for Issue #9"}' \
    > "${OUT_DIR}/status.json"
  exit 0
fi

mkdir -p "${OUT_DIR}/zeek" "${OUT_DIR}/suricata"
timeout --kill-after=10s "$TIMEOUT_SEC" zeek -C -r "$INPUT_PATH" "Log::default_logdir=${OUT_DIR}/zeek"
timeout --kill-after=10s "$TIMEOUT_SEC" suricata -r "$INPUT_PATH" -l "${OUT_DIR}/suricata" --runmode single
jq -n \
  --arg job_id "$JOB_ID" \
  --arg input "$PCAP_NAME" \
  '{status:"completed", job_id:$job_id, input:$input}' \
  > "${OUT_DIR}/status.json"
