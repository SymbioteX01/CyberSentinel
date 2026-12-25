# CyberSentinel Edge v2.0 — Hardened Static Sibling Packet Sandbox
# Runs strictly with:
#   network_mode: none, read_only: true, cap_drop: [ALL],
#   no-new-privileges:true, non-root UID/GID 10001:10001, ZERO docker.sock.
# NO PyShark, NO Scapy.

FROM debian:bookworm-slim

# Pinned release metadata — verified against live repository indexes (2026-12-26).
# NOTE:
#   - Debian Bookworm main does NOT ship Suricata 6.0.10; official bookworm-backports
#     ships suricata=1:7.0.10-1~bpo12+1 (amd64).
#   - OBS security:zeek/Debian_12 no longer ships zeek-6.0; current LTS line is
#     zeek-9.0=9.0.2-0 (amd64) signed by fingerprint F9FA0223B56B116C363737EF5DA57BDD6DD785CA.
ARG SURICATA_PKG_VERSION="1:7.0.10-1~bpo12+1"
ARG SURICATA_VERSION="7.0.10"
ARG ZEEK_PACKAGE="zeek-9.0"
ARG ZEEK_PKG_VERSION="9.0.2-0"
ARG ZEEK_VERSION="9.0.2"
ARG ZEEK_OBS_KEY_FPR="F9FA0223B56B116C363737EF5DA57BDD6DD785CA"

ENV DEBIAN_FRONTEND=noninteractive \
    PATH="/opt/zeek/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    CS_ZEEK_VERSION=${ZEEK_VERSION} \
    CS_ZEEK_PKG_VERSION=${ZEEK_PKG_VERSION} \
    CS_SURICATA_VERSION=${SURICATA_VERSION} \
    CS_SURICATA_PKG_VERSION=${SURICATA_PKG_VERSION}

RUN groupadd --gid 10001 sandbox \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin sandbox \
    && mkdir -p /app/zeek /app/suricata /etc/suricata/rules /spool/in /spool/out /etc/apt/keyrings \
    && chown 10001:10001 /spool/out \
    && chmod 0555 /app /app/zeek /app/suricata /spool/in \
    && chmod 0750 /spool/out

# 1. Base tooling + Suricata from official Debian bookworm-backports (strictly pinned).
RUN set -eu \
    && test -n "${SURICATA_PKG_VERSION}" \
    && echo "deb http://deb.debian.org/debian bookworm-backports main" > /etc/apt/sources.list.d/bookworm-backports.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        gnupg \
        python3 \
        jq \
    && apt-get install -y --no-install-recommends -t bookworm-backports \
        "suricata=${SURICATA_PKG_VERSION}" \
    && rm -rf /var/lib/apt/lists/*

# 2. Zeek from official openSUSE Build Service (security:zeek/Debian_12) via signed keyring.
#    Verifies exact PGP key fingerprint AND requires mandatory exact ZEEK_PKG_VERSION.
#    No apt-key, no fallback to unpinned package revisions.
RUN set -eu \
    && test -n "${ZEEK_PKG_VERSION}" \
    && curl -fsSL https://download.opensuse.org/repositories/security:zeek/Debian_12/Release.key \
        | gpg --dearmor -o /etc/apt/keyrings/security_zeek.gpg \
    && chmod 0644 /etc/apt/keyrings/security_zeek.gpg \
    && gpg --show-keys --with-colons /etc/apt/keyrings/security_zeek.gpg \
        | awk -F: '/^fpr:/ {print $10}' \
        | grep -Fxq "${ZEEK_OBS_KEY_FPR}" \
    && echo "deb [signed-by=/etc/apt/keyrings/security_zeek.gpg] https://download.opensuse.org/repositories/security:/zeek/Debian_12/ /" \
        > /etc/apt/sources.list.d/security_zeek.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends "${ZEEK_PACKAGE}=${ZEEK_PKG_VERSION}" \
    && apt-get purge -y --auto-remove curl gnupg \
    && rm -rf /var/lib/apt/lists/*

COPY --chmod=0555 network/sandbox/supervisor.py /app/supervisor.py
COPY --chmod=0555 network/sandbox/entrypoint.sh /app/entrypoint.sh
COPY --chmod=0444 network/zeek/offline.zeek /app/zeek/offline.zeek
COPY --chmod=0444 network/suricata/suricata-offline.yaml /app/suricata/suricata-offline.yaml
COPY --chmod=0444 network/suricata/rules/local-mvp.rules /etc/suricata/rules/local-mvp.rules

# 3. Build-time verification hooks (fail-closed if any binary, version, config, or perm drifts).
RUN set -eu \
    && test -x /opt/zeek/bin/zeek \
    && ZEEK_OUT="$(/opt/zeek/bin/zeek --version)" \
    && echo "Verified Zeek: ${ZEEK_OUT}" \
    && echo "${ZEEK_OUT}" | grep -Fq "version ${ZEEK_VERSION}" \
    && test -x /usr/bin/suricata \
    && SURI_OUT="$(/usr/bin/suricata -V)" \
    && echo "Verified Suricata: ${SURI_OUT}" \
    && echo "${SURI_OUT}" | grep -Fq "version ${SURICATA_VERSION}" \
    && test -x /usr/bin/python3 \
    && /usr/bin/python3 -m py_compile /app/supervisor.py \
    && test -x /app/entrypoint.sh \
    && test -r /app/zeek/offline.zeek \
    && test -r /app/suricata/suricata-offline.yaml \
    && test -r /etc/suricata/rules/local-mvp.rules \
    && test "$(id -u sandbox)" = "10001" \
    && test "$(id -g sandbox)" = "10001"

USER 10001:10001
WORKDIR /app

ENTRYPOINT ["/app/entrypoint.sh"]
