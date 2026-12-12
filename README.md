# Host Authentication & Failed-Login Log Triage

Proof-of-concept SOC triage project correlating Linux SSH authentication logs (`sample_auth.log`) and Windows Security logon events (`sample_win_events.csv`) using a standard-library Python script (`triage_logins.py`).

## Prepared By
- **Author:** Abhishek Sharma (SOC Analyst Intern)
- **Organization:** ABM Techno-Matrix Pvt. Ltd.
- **Environment:** Isolated Local Lab (Linux & Windows)

## Files in This Repository
- `triage_logins.py` — Parses SSH and Windows logon events, aggregates failures/successes by source IP, flags IPs with 5 or more failures, and lists targeted accounts.
- `sample_auth.log` — Sample Linux SSH log containing a baseline key logon from `192.168.56.10` and 14 failed SSH attempts from `192.168.56.20`.
- `sample_win_events.csv` — Sample Windows Security log export containing Event ID `4624` (success) and Event ID `4625` (13 failures).
- `Host Auth & Failed-Login Log Triage Report.pdf` — Final 9-page proof-of-concept report.

## How to Run
```bash
python3 triage_logins.py
```

## Triage Summary
- **`192.168.56.20` (`HIGH - Brute-Force Burst`):** 27 failed attempts (14 Linux SSH + 13 Windows Event ID 4625), 0 successes.
- **`192.168.56.10` (`LOW - Benign / Expected`):** 0 failed attempts, 2 expected logins (`admin_ops`, `svc_backup`).

## Scope Boundary
Executed strictly in an isolated local virtual lab for ABM Techno-Matrix Pvt. Ltd. No production infrastructure was accessed.