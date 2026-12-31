# Incident Report — Password spraying against Active Directory

- **Report ID:** ACD-IR-03
- **Analyst:** written by Claude from the live alert record; to be reviewed and owned by A. Bembalgi
- **Date of activity:** 2026-12-17
- **Classification:** True positive — authorised internal test

## 1. Summary

At 10:45 UTC on 2026-12-17, domain controller `DC01` recorded five failed network
logons from a single source, each against a different account, over nine seconds.
Wazuh raised rule **100200** (password spraying, level 10, T1110.003) on the fifth
distinct account, `backup`, 0.9 seconds after the last failure.

The pattern is the inverse of a brute force: **one** password tried against many
accounts (`lab/windows/spray_test.sh` uses a single wrong password for all five),
so no account accumulates enough failures to lock out.

## 2. Alert

| Field | Value |
|---|---|
| Rule | `100200` (level 10, T1110.003 — Password Spraying) |
| Agent | `DC01` (real Wazuh agent on the domain controller) |
| Source | `10.10.10.1` |
| Agent ID / DC address | `003` / `10.10.10.10` |
| Account at trigger | `backup` (fifth distinct account) |
| Rule frequency / fired | 5 / 1 |
| Underlying events | Five Windows Security 4625, all logon type 3 (network) |

## 3. Timeline (UTC)

| Time (UTC) | Account | `subStatus` | Gap |
|---|---|---|---|
| 10:45:39.753 | `jsmith` | `0xC000006A` — wrong password | — |
| 10:45:41.894 | `svc-sqlbackup` | `0xC000006A` — wrong password | 2.141 s |
| 10:45:43.975 | `administrator` | `0xC000006A` — wrong password | 2.081 s |
| 10:45:46.081 | `sqladmin` | `0xC0000064` — no such user | 2.106 s |
| 10:45:48.190 | `backup` | `0xC0000064` — no such user | 2.109 s |
| **10:45:49.122** | **Rule 100200 fires** | level 10, T1110.003 | 0.932 s |

The intervals are the tell: 2.141, 2.081, 2.106, 2.109 seconds. A person can type a
password every two seconds, but not with that regularity. The *evenness* of the
gap is what says "script", not the speed.

**A second spray run was recorded the same morning**, with its alert at 11:02:51
against the same account. This report covers the 10:45 run, because that is the
run for which both the alert and all five underlying events were preserved.

## 4. Evidence

- `reports/evidence/incident-03-spray/alert_100200.json` — the saved alert (a trimmed record: timestamp, rule and agent, not the full raw alert).
- `reports/evidence/incident-03-spray/raw_4625_events.jsonl` — the five underlying failures.
- `reports/evidence/incident-03-spray/alerts.json` — the later 11:02 run, kept for completeness and **not** the basis of this report.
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
| `0xC000006A` | Wrong password, account **exists** | 3 (`jsmith`, `svc-sqlbackup`, `administrator`) |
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

1. **No rule of mine links a following success.** Rule 100200 reports the
   spraying; none of my custom rules raises severity if a 4624 from the same
   source follows. The honeypot chain does exactly this (100110 → 100111) and the
   Windows side should mirror it.

   **Check the stock ruleset before writing one.** Wazuh 4.14.11 ships rule
   **40112** (level 12, `timeframe 240`): `if_group authentication_success` +
   `if_matched_group authentication_failures` + `same_source_ip`, mapped to T1078
   and T1110 — designed for exactly this. Whether it fires on our Windows events
   is unverified: the stock Windows failure rule 60122 sits in group
   `authentication_failed`, not `authentication_failures`, though other Windows
   rules do carry the plural group. Verifying this is the next step, because
   writing a custom rule that duplicates a stock one is a real cost — it is a
   second thing to maintain and a second thing to tune.
2. **The 120-second window is tunable and untested against real noise.** A patient
   actor spraying slowly over hours evades it. Tuning requires baseline data from a
   busy domain, which this lab does not have.
3. **No lockout policy is configured**, so the lab cannot demonstrate the
   trade-off between lockout and spray resistance. Worth stating as a known gap.
