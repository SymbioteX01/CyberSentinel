#!/bin/sh
set -eu

# CyberSentinel Edge v2.0 — Fixed Packet Sandbox Entrypoint
# Delegates directly to the reviewed Python supervisor (no shell command interpolation).

exec /usr/bin/python3 /app/supervisor.py "$@"
