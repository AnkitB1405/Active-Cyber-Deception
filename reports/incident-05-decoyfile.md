# Incident Report — Decoy file opened (deception trip-wire)

- **Report ID:** ACD-IR-05
- **Analyst:** written by Claude from the live alert record; to be reviewed and owned by A. Bembalgi
- **Date of activity:** 2026-12-17
- **Classification:** True positive — authorised internal test; deception trip-wire

## 1. Summary

At 11:06:20 UTC on 2026-12-17, the decoy file
`C:\Shares\IT\admin-passwords.xlsx` was read on `DC01`. Wazuh raised rule
**100301** (level 13, T1083). The file is bait: it contains nothing of value and
no legitimate process has any reason to open it.

## 2. Alert

| Field | Value |
|---|---|
| Rule | `100301` (level 13, T1083 — File and Directory Discovery) |
| Agent | `DC01` |
| Object | `C:\Shares\IT\admin-passwords.xlsx` |
| Accessed by | `Administrator` |
| Underlying event | Windows Security 4663 (object access) |

## 3. Timeline (UTC)

| Time | Event |
|---|---|
| 11:06:20 | 4663 — read access to the decoy file on the IT share |
| 11:06:20 | Rule 100301 fires on the object path |

## 4. Evidence

- `reports/evidence/incident-05-decoyfile/alerts.json` — the triggering alert.
- `samples/windows/rule10_decoyfile_real.jsonl` — retained as a regression case.
- `lab/windows/setup.ps1:119` — creation of the file, share and the SACL that makes a read auditable.

## 5. Analysis

**Why a read is logged at all.** By default, reading a file generates no Windows
event. Event 4663 is produced only where a **SACL** (system access control list)
is set on the object *and* the File System audit subcategory is enabled. Both are
configured deliberately: `setup.ps1` applies the SACL to the decoy, and the audit
policy is applied after domain-controller promotion so that promotion cannot reset
it. **Without the SACL there is no event, and therefore no detection** — the file
alone is not a trip-wire.

**Why the filename is the detection.** The rule matches on the object path, not on
behaviour. `admin-passwords.xlsx` on an IT share is irresistible to anyone
enumerating a compromised domain and useless to everyone else. As with the
Kerberoast decoy, the detection does not model how an actor behaves; it waits for
them to touch something that has no legitimate users.

**A pattern-matching lesson is embedded here.** The rule's path pattern uses
`\\+` — one or more backslashes — because Windows paths arrive JSON-escaped and
the doubling broke a naive single-backslash pattern. The real captured event
records the object as `C:\\\\Shares\\\\IT\\\\admin-passwords.xlsx`. The
hand-written sample that assumed single backslashes is deliberately kept beside
the real one in the test suite, so the suite would fail again if the pattern
regressed.

**Known false positives.** Backup agents, antivirus scanners and search indexers
read every file on a share and would trip this rule. They are excluded by account
where observed. A trip-wire on a file is only as quiet as the share it sits on.

## 6. Scope and impact

No impact. The file contains no credentials. Its only function is to be opened.

**Honest limitations:**
- The read was performed on the domain controller as `Administrator` by
  `lab/windows/test_dc.sh`, not by an actor arriving from elsewhere.
- Level 13 sits below the Kerberoast decoy's 14, which is defensible: opening a
  file implies discovery, whereas requesting a ticket implies an actor already
  working toward credential access. Both imply the domain is already compromised.
- A single decoy file on a single share is thin coverage. Real deception
  deployments seed many, across shares that differ in plausibility.

## 7. Response

Verification only. In production this alert means an authenticated actor is
enumerating file shares for credentials — treat as confirmed intrusion, identify
the account, review everything else it accessed in the same session, and assume
any real credential material on reachable shares is exposed.

## 8. Improvement

1. **Seed more decoys, on more shares.** One file is one trip-wire, and an actor
   who misses it learns nothing about being watched.
2. **Nothing alerts if the file is copied rather than read.** `rules/README.md`
   notes T1005 (Data from Local System) would fit a copy. Detecting exfiltration
   of the decoy, not just its opening, is a worthwhile next rule.
3. **Exclusions are reactive.** Backup and AV accounts are excluded "if seen"
   rather than enumerated in advance, so the first scheduled backup after a change
   can produce a false positive. Listing the expected service accounts up front
   would be cleaner.
