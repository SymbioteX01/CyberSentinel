# CyberSentinel Edge v2.0 — Static Isolated Packet Sandbox Skeleton
# Hardened for offline PCAP processing with Zeek & Suricata (NO PyShark/Scapy).
# Runs with: network_mode: none, read_only: true, cap_drop: ALL, non-root 10001:10001.

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN groupadd --gid 10001 sandbox \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin sandbox \
    && mkdir -p /app /spool/in /spool/out \
    && chown 10001:10001 /spool/out \
    && chmod 0555 /app /spool/in \
    && chmod 0750 /spool/out

# Install coreutils/timeout & jq; Zeek and Suricata packages are added in Issue #9
# via verified offline/pinned apt repositories so the image stays lean in Phase 1.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates jq \
    && rm -rf /var/lib/apt/lists/*

COPY --chmod=0555 entrypoint.sh /app/entrypoint.sh

USER 10001:10001
WORKDIR /app

ENTRYPOINT ["/app/entrypoint.sh"]
