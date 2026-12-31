# Incident reports

Five incident reports are the core deliverable of this project: the lab is the
infrastructure, and these show the analyst work on top of it. Each uses
[`TEMPLATE.md`](TEMPLATE.md) (eight sections) and states clearly whether the
activity was **real** (seen by the honeypot) or **simulated** (run in the lab).

## The planned set

| # | Incident | Source of activity | Rule(s) | Status |
|---|---|---|---|---|
| 1 | Honeypot: brute force into a successful login | `lab/attacks/attack.sh bruteforce` (or real honeynet data) | 100110, 100111 | **written** ([incident-01-bruteforce.md](incident-01-bruteforce.md)), evidence captured 2026-12-17 |
| 2 | Honeypot: post-login download + SSH key implant | `lab/attacks/attack.sh session` | 100112, 100400, 100113 | **written** ([incident-02-session.md](incident-02-session.md)), evidence captured 2026-12-17 |
| 3 | Windows: password spraying across accounts | `lab/windows/spray_test.sh` | 100200 | **written** ([incident-03-spray.md](incident-03-spray.md)), evidence captured 2026-12-17 |
| 4 | Windows: Kerberoasting the decoy service account | attacker VM (GetUserSPNs) | 100300 | **written** ([incident-04-kerberoast.md](incident-04-kerberoast.md)), evidence captured 2026-12-17 |
| 5 | Windows: decoy file opened (deception trip-wire) | `lab/windows/test_dc.sh` decoy read | 100301 | **written** ([incident-05-decoyfile.md](incident-05-decoyfile.md)), evidence captured 2026-12-17 |

At least one report must examine a **false positive** — the cleanest candidate
is the clean `jsmith` login that fires 100102 but not the brute-force rule, or a
benign encoded-PowerShell command line.

## Workflow

1. Trigger the activity (scripts above) against the running lab.
2. Pull the triggering alert from the manager:
   `grep -a '"id":"<rule>"' /var/ossec/logs/alerts/alerts.json | tail`
3. Save the raw alert and supporting log lines under `reports/evidence/` (gitignored).
4. Enrich: look up any public source IP on AbuseIPDB and any file hash on VirusTotal.
   Lab/RFC-5737 addresses have no reputation — say so; that is itself a finding.
5. Write the report from the template. **You** do the analysis and verdict; the
   lead reviews it.

## What is published

Only the finished `*.md` reports (sanitised) go to GitHub. The `evidence/`
folder is gitignored, like `samples/` raw captures — see the repository
`.gitignore`.
