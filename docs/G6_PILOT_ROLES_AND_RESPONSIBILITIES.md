# CyberSentinel Edge — G6.3 Pilot Roles & Responsibilities

| Role | Responsibilities | Required Permissions |
| :--- | :--- | :--- |
| **Pilot Sponsor / Asset Owner** | Grants written authorisation, approves monitored scope and retention, receives weekly status and risk updates | None in application (governance role) |
| **Named Administrator** | Provisions environment/secrets, runs migrations, monitors `/api/v1/health/ready`, manages user accounts, verifies backups and audit chain | `admin` |
| **Named Security Analyst** | Reviews uploads, triages detections respecting epistemic tiers, manages incidents, records notes, submits response recommendations for approval | `analyst` |
| **Response Approver** | Explicitly approves or rejects human-gated response recommendations before any external manual action | `admin` (or designated senior reviewer) |
| **Backup & Recovery Owner** | Executes scheduled PostgreSQL `pg_dump` + external artifact volume backups and verifies checksums/restores | Host/storage operator |

## Access Review & Offboarding
- Review active `users` accounts every 30 days and immediately upon staff departure.
- Disable unused accounts immediately; preserve `audit_logs` history (never delete).
- Rotate `JWT_SECRET_KEY`, database passwords, and admin credentials upon suspected exposure or end of pilot.
