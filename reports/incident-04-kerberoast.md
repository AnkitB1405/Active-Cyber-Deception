# Incident Report — Kerberoasting a decoy service account

- **Report ID:** ACD-IR-04
- **Analyst:** written by Claude from the live alert record; to be reviewed and owned by A. Bembalgi
- **Date of activity:** 2026-12-17
- **Classification:** True positive — authorised internal test; deception trip-wire

## 1. Summary

At 11:06:20 UTC on 2026-12-17, a Kerberos service ticket was requested for
`svc-sqlbackup` — a decoy account that exists only to be requested. Wazuh raised
rule **100300** (level 14, T1558.003), the highest-severity rule in the set.

The ticket was issued with **AES256 encryption (`0x12`), not RC4**. This is the
most instructive detail in the entire project: the industry-standard heuristic for
detecting Kerberoasting is to alert on RC4 tickets, and that heuristic would have
missed this attack completely.

## 2. Alert

| Field | Value |
|---|---|
| Rule | `100300` (level 14, T1558.003 — Kerberoasting) |
| Agent | `DC01` |
| Service requested | `svc-sqlbackup` |
| Requested by | `Administrator@ACD.LAB` |
| Source address | `::1` |
| Ticket encryption type | `0x12` (AES256-CTS-HMAC-SHA1-96) |
| Underlying event | Windows Security 4769 |

## 3. Timeline (UTC)

| Time | Event |
|---|---|
| 11:06:20 | 4769 service ticket request for SPN `MSSQLSvc/sql01.acd.lab` (decoy) |
| 11:06:20 | Rule 100300 fires on the service name |

## 4. Evidence

- `reports/evidence/incident-04-kerberoast/alerts.json` — the triggering alert.
- `samples/windows/rule9_kerberoast_real.jsonl` — retained as a regression case.
- `lab/windows/setup.ps1:113` — the decoy account's creation, including its description.

## 5. Analysis

**Why Kerberoasting works.** Any authenticated domain user may request a service
ticket for any Service Principal Name. Part of that ticket is encrypted with a key
derived from the service account's password. The actor takes the ticket offline
and cracks it at their own pace, with nothing further logged on the network. The
request itself is the only observable moment — which is why 4769 is the event that
matters.

**Why the decoy beats a behavioural rule — proven here.** RC4-encrypted tickets
(`0x17`) crack far faster than AES, so "alert on RC4" is common advice. Our own
captured ticket is `0x12`. A rule keyed on encryption type would have produced
nothing.

Rule 100300 does not look at encryption type at all. It matches
`win.eventdata.serviceName` against `svc-sqlbackup` — an account that no
legitimate process has any reason to request. The encryption type appears only in
the alert's description, as context for the analyst. The detection therefore does
not depend on *how* the actor behaves; it depends on them touching something with
no legitimate users. **That is the argument for deception over behavioural
heuristics, in one piece of evidence.**

**A rule-engine lesson is embedded here too.** This rule initially never fired:
Wazuh's stock rule `92651` sat under the same Kerberos parent at level 0, matched
first, and stopped the walk — Wazuh follows only the first matching child. The fix
was to name the stock rule explicitly in the parent list
(`rules/decoy_rules.xml`: `<if_sid>60106,60131,92651</if_sid>`). A detection that
is silent is worse than no detection, because you believe you are covered.

**Known false positives.** SPN scanners and AD inventory tools legitimately
enumerate every SPN and would trip this rule. They are excluded by name, not by
pretending they do not exist.

## 6. Scope and impact

No impact. `svc-sqlbackup` grants no access to anything; it exists solely as bait.
Its password is long and random, so even a cracked ticket yields nothing usable.

**Honest limitations:**
- The source address is `::1` — the request was issued **on the domain controller
  itself**, as `Administrator`, because `lab/windows/test_dc.sh` runs there. Say
  "I requested the ticket in the lab"; never "the attacker machine requested it".
- The decoy is not perfectly camouflaged. Its description reads *"Legacy SQL
  backup service - DO NOT USE (decommissioned, replaced by sql02)"*, which is
  designed to look like a neglected legacy account — attractive precisely because
  neglected accounts tend to have stale passwords. But a careful actor who checks
  the last-logon timestamp would find it has never logged on, which is a tell.

## 7. Response

Verification only. In production, a ticket request for a decoy SPN is treated as a
confirmed intrusion: the requesting account is already authenticated, so the
questions are how that account was obtained and what else it has touched. Response
is to disable the requesting account, hunt for its other activity, and treat every
service account password as exposed until proven otherwise.

## 8. Improvement

1. **Prevention is absent and will be asked about.** The real fix for
   Kerberoasting is group Managed Service Accounts, where Windows rotates a long
   random password automatically. Failing that, long random service-account
   passwords. Note carefully: switching from RC4 to AES is **not** a fix — this
   incident is the proof. Password strength is the control; the cipher is a speed
   bump.
2. **One decoy is one trip-wire.** Several decoys with different plausible SPNs
   would both improve coverage and reduce the chance the actor avoids the one.
3. **Last-logon is a detectable tell.** Periodically "using" the decoy would make
   it harder to identify, at the cost of generating benign 4769s.
