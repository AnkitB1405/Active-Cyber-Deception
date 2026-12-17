# Incident Report — <short title>

> **Type:** REAL (honeypot) | SIMULATED (lab)  ·  **Analyst:** <name>  ·  **Date:** <YYYY-MM-DD>
> **Alert:** rule <id> (<name>)  ·  **ATT&CK:** <Txxxx.xxx>  ·  **Severity:** low | medium | high

## 1. Summary
Three sentences: what happened, how serious, and the verdict (true positive / false positive).

## 2. Alert
Which rule fired and why — the field(s) that matched, and the raw alert ID. Paste the `alerts.json` entry (sanitised) or reference the evidence file.

## 3. Timeline (UTC)
| Time (UTC) | Event |
|---|---|
| | |

## 4. Evidence
The log lines, commands, source addresses and file hashes that support the timeline. Each item points to a file under `evidence/` (gitignored) or a sanitised excerpt here.

- Source IP: `` — AbuseIPDB: <score/verdict>
- File hash: `` — VirusTotal: <detections>

## 5. Analysis
The verdict and your confidence. State the other explanations you considered and why you ruled them out. This is the part an interviewer will probe — write it in your own words.

## 6. Scope and impact
What was and was not affected. For the lab, say plainly it is contained.

## 7. Response
Containment, eradication, recovery — the steps you took or would take.

## 8. Improvement
What changed in the rule or the system as a result (tuning, a new rule, a config fix), or why nothing needed to change.
