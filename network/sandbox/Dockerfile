# CyberSentinel Edge v2.0 — Hardened Static Sibling Packet Sandbox
# Runs strictly with:
#   network_mode: none, read_only: true, cap_drop: [ALL],
#   no-new-privileges:true, non-root UID/GID 10001:10001, ZERO docker.sock.
# NO PyShark, NO Scapy.

FROM debian:bookworm-slim

# Pinned release metadata (verify apt package versions & image digest at build time)
ARG SURICATA_PKG_VERSION="1:6.0.10-1"
ARG ZEEK_VERSION="6.0.9"
ENV DEBIAN_FRONTEND=noninteractive \
    CS_ZEEK_VERSION=${ZEEK_VERSION} \
    CS_SURICATA_VERSION=${SURICATA_PKG_VERSION}

RUN groupadd --gid 10001 sandbox \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin sandbox \
    && mkdir -p /app/zeek /app/suricata /etc/suricata/rules /spool/in /spool/out \
    && chown 10001:10001 /spool/out \
    && chmod 0555 /app /app/zeek /app/suricata /spool/in \
    && chmod 0750 /spool/out

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        python3 \
        jq \
        "suricata=${SURICATA_PKG_VERSION}" \
    && rm -rf /var/lib/apt/lists/*

COPY --chmod=0555 network/sandbox/supervisor.py /app/supervisor.py
COPY --chmod=0555 network/sandbox/entrypoint.sh /app/entrypoint.sh
COPY --chmod=0444 network/zeek/offline.zeek /app/zeek/offline.zeek
COPY --chmod=0444 network/suricata/suricata-offline.yaml /app/suricata/suricata-offline.yaml
COPY --chmod=0444 network/suricata/rules/local-mvp.rules /etc/suricata/rules/local-mvp.rules

# NOTE: Zeek package installation should be pinned from the verified offline/OBS
# Debian bookworm repository when building on an internet-enabled build host:
#   apt-get install -y zeek-lts=${ZEEK_VERSION}
# Verify resulting image digest and record in network/sandbox/README.md.

USER 10001:10001
WORKDIR /app

ENTRYPOINT ["/app/entrypoint.sh"]
