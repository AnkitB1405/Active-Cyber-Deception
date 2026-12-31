# Incident Report — Post-compromise tool transfer and SSH key implant (honeypot)

- **Report ID:** ACD-IR-02
- **Analyst:** written by Claude from the live alert record; to be reviewed and owned by A. Bembalgi
- **Date of activity:** 2026-12-17
- **Classification:** True positive — authorised internal test

## 1. Summary

Inside the successful honeypot session from ACD-IR-01, the actor fetched a remote
script over plain HTTP and appended an SSH public key to `root`'s
`authorized_keys`. Three alerts fired: Cowrie rules **100112** (file download,
level 12) and **100113** (SSH key written, level 12), and Suricata signature
**9000001** via rule **100400** (level 10), which saw the outbound fetch
independently on the NAT interface.

This is the clearest demonstration in the lab of why two sensors are deployed:
the same action was observed twice, from two vantage points, with different detail.

## 2. Alert

| Field | Value |
|---|---|
| Rules | `100112` (L12, T1105), `100113` (L12, T1098.004), `100400` (L10, T1105) |
| Cowrie session | `e61cd6f35091` — the same session as the second success in ACD-IR-01 |
| URL fetched | `http://1.1.1.1/test.sh` |
| Key written to | `/root/.ssh/authorized_keys` |
| Suricata source | `172.16.239.128`, interface `nat0`, Suricata event time 11:03:19 UTC |

## 3. Timeline (UTC)

| Time | Event | Sensor |
|---|---|---|
| 11:03:19 | HTTP GET for a script-like path from a bare IP address, leaving the honeypot | Suricata (sid 9000001) |
| 11:04:24 | `cowrie.session.file_download` — `http://1.1.1.1/test.sh` | Cowrie (rule 100112) |
| 11:04:24 | `cowrie.session.file_download` with `destfile` under `.ssh/authorized_keys` | Cowrie (rule 100113) |

Suricata's own event timestamp precedes the Cowrie alert write. Both describe the
same fetch; the difference reflects when each sensor's record reached the manager,
not two separate downloads. **Use the sensor's own timestamp for the timeline, not
the SIEM's.**

## 4. Evidence

- `reports/evidence/incident-02-session/alerts.json` — all three alert records.
- `honeypot/suricata/rules/acd.rules` — signature 9000001.
- `rules/cowrie_rules.xml` — rules 100112 and 100113.

## 5. Analysis

**Two techniques, two tactics.** The download maps to T1105 (Ingress Tool
Transfer); the key write maps to T1098.004 (Account Manipulation: SSH
Authorized Keys), which is persistence. The second matters more: a password can be
changed, but a key implanted in `authorized_keys` survives a password reset and
grants quiet re-entry. That is why both sit at level 12.

**Why rule 100112 requires a URL.** Cowrie logs plain file writes as
`file_download` events too — `echo key >> authorized_keys` produces one with no
`url` field. Without the URL requirement, every ordinary file write would be
counted as a download and the download statistics would be meaningless. The key
write itself is unaffected: rule 100113 is deliberately listed *before* 100112 in
`cowrie_rules.xml`, and Wazuh fires only the first matching sibling, so a key write
reports as the more specific persistence event.

**What each sensor contributed.** Cowrie, sitting inside the session, had the
command, the URL and the file hash. Suricata, watching the wire, had neither the
session nor the user — but it saw the request leave and matched it on structure: a
bare IP address in the `Host` header **and** a script-like path. Both conditions
are required; the signature's own test set confirms that a bare address requesting
`/index.html` does not fire, and nor does a script fetched from a named host.

Had Cowrie been the only sensor, a tool transfer that bypassed the emulated shell
would have been invisible. Had Suricata been the only sensor, the key implant —
which never crosses the network — would have been invisible. Neither sensor alone
tells the story.

## 6. Scope and impact

No impact. The emulated shell has no real filesystem; the "key" was written into
Cowrie's fake file tree and grants access to nothing. The fetched URL
(`1.1.1.1/test.sh`) is a test target and returns no payload.

**Honest limitations:**
- The source was the VMware host on the DMZ segment (`10.20.20.1`), not the attacker VM.
- The honeypot's own outbound HTTP is permitted by design (80/443 to public
  addresses), which is exactly how Suricata got to see this. That permission is
  also the residual egress gap noted in the isolation review.

## 7. Response

Verification only, as the activity was authorised. On a production host this
combination warrants immediate isolation: the key implant means credential
rotation alone would not evict the actor. Required actions would be removing the
unauthorised key, auditing every `authorized_keys` file on the host, and treating
the fetched script as a known-bad indicator.

**The fetched file was not executed and must never be.** Captured samples are
evidence, not software.

## 8. Improvement

1. **Hash enrichment is not wired in.** Cowrie records a `shasum` for downloads,
   but nothing looks it up. A standing step against a reputation service would
   turn "a file was fetched" into "a known dropper was fetched".
2. **The Suricata signature is narrow on purpose and will miss HTTPS.** Any
   dropper served over TLS from a bare IP is invisible to it. This is an accepted
   limitation, not an oversight — state it before being asked.
3. **No alert correlates the two sensors.** A human linked them here. A rule that
   raises severity when Cowrie and Suricata describe the same transfer within a
   short window would be a genuine improvement and is a good next build.
