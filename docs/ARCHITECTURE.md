# FireHothram — Ember Trap
## Alpha architecture
Browser → Flask API → SQLite. EMBER creates opaque dummy URLs; SPARK records interactions and failed authentication; FLARE assigns simple fixed severities; AGNI displays recent events and permits review; ASH exports event metadata with SHA-256 checks. No external traffic capture, credential collection or automatic containment. The database retains up to 10,000 recent events; exports are not immutable forensic evidence.
## Requirements
Python 3.11+ recommended, pip, browser. Run locally with the commands in README.
## Demonstration
Sign in, create a decoy, open its URL on localhost, refresh the dashboard, review the event and export JSON. A 404 response is intentional.
## Roadmap
Isolated decoy process, scoped ingestion, monitored file agent, incident correlation, role-based access, server-side sessions, MFA, recovery, backup, formal tests and production deployment. No public deployment until security review.
