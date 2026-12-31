# Incident Report — Password spraying against Active Directory

- **Report ID:** ACD-IR-03
- **Analyst:** written by Claude from the live alert record; to be reviewed and owned by A. Bembalgi
- **Date of activity:** 2026-12-17
- **Classification:** True positive — authorised internal test

## 1. Summary

At 11:02:51 UTC on 2026-12-17, domain controller `DC01` recorded a series of
failed network logons from a single source against several different accounts.
Wazuh raised rule **100200** (password spraying, level 10, T1110.003) when the
fifth distinct account was attempted — the account named in the alert is `backup`.

The pattern is the inverse of a brute force: few attempts per account, many
accounts, so that no single account locks out.

## 2. Alert

| Field | Value |
|---|---|
| Rule | `100200` (level 10, T1110.003 — Password Spraying) |
| Agent | `DC01` (real Wazuh agent on the domain controller) |
| Source | `10.10.10.1` |
| Account at trigger | `backup` |
| Underlying events | Windows Security 4625, logon type 3 (network) |

## 3. Timeline (UTC)

| Time | Event |
|---|---|
| ~11:02:4x | Successive 4625 failures from `10.10.10.1`, each against a different account |
| 11:02:51 | Rule 100200 fires on the fifth distinct `targetUserName` within 120 s |

## 4. Evidence

- `reports/evidence/incident-03-spray/alerts.json` — the triggering alert.
- `reports/evidence/incident-03-spray/raw_4625_events.jsonl` — the underlying failures.
- `samples/windows/rule5_spray_real.jsonl` — the same events, retained as a regression test case.

## 5. Analysis

**How the rule distinguishes spraying from brute force.** Both count to five. The
brute-force rule (100110) counts five failures from one source within 600 seconds.
The spraying rule counts five within **120 seconds** and adds one decisive
condition: `different_field win.eventdata.targetUserName`. The victim must change
each time. One user mistyping five times does not fire it; five different accounts
from one address does.

**Read `subStatus`, not `status`.** In the captured events, `status` is
`0xC000006D` on every record — it simply means the logon failed. The useful
detail is in `subStatus`, which varies:

| `subStatus` | Meaning | Count in this capture |
|---|---|---|
| `0xC000006A` | Wrong password, account **exists** | 3 |
| `0xC0000064` | No such user | 2 (`sqladmin`, `backup`) |

That split is intelligence in its own right: it tells you which account names the
actor guessed correctly. An actor spraying a list of likely service-account names
learns the same thing, which is why the failures matter even though none succeeded.

**Logon type 3** confirms these were network logons (SMB in this case) rather than
interactive sign-ins at a console.

## 6. Scope and impact

No accounts were compromised; every attempt failed. No lockout occurred, which is
the point of the technique and the reason detection must carry the weight that
lockout policy does not.

**Honest limitation:** the source `10.10.10.1` is the VMware host's address on the
lab segment. The spray was issued from the laptop by `lab/windows/spray_test.sh`,
not from the attacker VM. The events and the detection are real; the origin is a
scripted local exercise.

## 7. Response

Verification only. In production the response would be: confirm whether any
attempt succeeded (search 4624 from the same source in the same window), identify
the source host, block or isolate it, and review whether the account names tried
indicate the actor already holds a directory listing — because a well-chosen
account list implies prior reconnaissance.

## 8. Improvement

1. **A success in the same window is not correlated.** Rule 100200 reports the
   spraying; nothing raises severity if a 4624 from the same source follows. The
   honeypot chain does exactly this (100110 → 100111) and the Windows side should
   mirror it. This is the single most valuable addition to the rule set.
2. **The 120-second window is tunable and untested against real noise.** A patient
   actor spraying slowly over hours evades it. Tuning requires baseline data from a
   busy domain, which this lab does not have.
3. **No lockout policy is configured**, so the lab cannot demonstrate the
   trade-off between lockout and spray resistance. Worth stating as a known gap.
