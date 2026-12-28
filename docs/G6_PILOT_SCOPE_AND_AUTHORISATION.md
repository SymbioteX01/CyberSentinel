# CyberSentinel Edge — G6.3 Pilot Scope & Authorisation

## 1. Authorised Single-Organisation Model
CyberSentinel Edge may be piloted with **one explicitly authorised organisation** only after written sign-off covering:
- Legal/administrative owner approval to inspect specified network telemetry.
- Explicit list of monitored subnets, VLANs, sensors, or exported capture sources.
- Fixed pilot start date, duration, and review gate.
- Named Administrator and Named Security Analyst (see [G6_PILOT_ROLES_AND_RESPONSIBILITIES.md](G6_PILOT_ROLES_AND_RESPONSIBILITIES.md)).

## 2. Prohibited Activities
- No monitoring, capture, or analysis of third-party networks or unauthorised hosts.
- No autonomous destructive or blocking actions (firewall cuts, host isolation, account termination).
- No ingestion of personal/customer payloads outside the approved telemetry scope.
- No claims that ML classifications or forecasts prove compromise or guarantee attack prevention.

## 3. Authorisation Gate Checklist (Before Pilot Start)
- [ ] Written organisational authorisation signed by asset owner.
- [ ] Telemetry collection scope and retention window approved in writing.
- [ ] Pilot hardware profile selected (`lean` 8 GB or `standard` 16 GB).
- [ ] Dedicated non-shared environment isolated from production core switches.
- [ ] Backup/restore owner and emergency shutdown authority confirmed.
