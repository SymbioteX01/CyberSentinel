# CyberSentinel Edge v2.0 — Offline Zeek JSON Policy
# Preserves original Zeek field names; outputs structured JSON logs only.
# No external network access; no active probing.

redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_EPOCH;

# Disable unused noisy checksum validation on synthetic/offloaded captures
redef ignore_checksums = T;

# Ensure core telemetry logs stay enabled when relevant traffic is observed:
# conn.log, dns.log, http.log, ssl.log, files.log, notice.log, weird.log
@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl
@load base/files/extract
@load base/frameworks/notice
