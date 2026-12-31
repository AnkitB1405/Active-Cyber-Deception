# Rule evaluation against the CyberLab honeynet corpus

The lab's own tests prove the rules fire on *our* events. This scores them against
**real attacker traffic they were never tuned on**: the CyberLab honeynet dataset
(Zenodo [3687527](https://zenodo.org/records/3687527), CC BY 4.0) — 293 days of
Cowrie SSH-honeypot activity collected from internet-facing sensors in 2019–2020.

## Method

`rules/test_support/score_corpus.sh` runs the pipeline:

1. **`cyberlab_to_ndjson.py`** flattens each day. CyberLab ships a day as one big
   JSON array of `{session_id: [events…]}` wrappers, and anonymises the source IP
   to a stable hash in `src_ip_identifier`. The transform lifts each event out of
   its wrapper and copies that hash into `src_ip` — a faithful 1:1 stand-in the
   rules can group on. **The rules themselves are scored unmodified.**
2. **`eval_dataset.py`** streams the flattened events through the *actual* rule set
   in a throwaway `wazuh-manager` container (the same logtest path the unit tests
   use), counts what each rule fires, and counts raw ground-truth events straight
   from the data so recall is `fires ÷ independent count`, not a guess.

**Sample scored:** 21 days at a 14-day stride across the whole capture window
(2019-05-13 → 2020-02-18) — a representative spread, not a contiguous slice.
Re-run the full 293 days with `score_corpus.sh 1` (~10 h); it moves the sample
size, not the percentages below.

## Results (21 days, 11,289,755 events, 0 parse errors, 2,738 events/s)

| Rule | Level | Fired | What it caught |
|---|--:|--:|---|
| 100102 | 3 | 688,043 | successful honeypot logins (not preceded by brute force) |
| 100101 | 3 | 1,009,228 | failed logins |
| 100110 | 8 | 234,947 | **brute force** — 5+ failures from one source |
| 100111 | 10 | 37,686 | **login success after brute force** (intrusion confirmed) |
| 100113 | 12 | 2,082 | **SSH key written to `authorized_keys`** (persistence) |
| 100112 | 12 | 553 | **file downloaded from a URL** (ingress tool transfer) |

### Recall

- **Successful-login detection: 725,729 / 725,729 = 100%.** Every successful login
  in the data raised an alert — 688,043 as a low-severity `100102` and 37,686 as
  the high-severity `100111` because they followed a brute-force pattern. This is a
  pure decode-and-match result, independent of event timing.
- The event accounting is exact: 9,317,216 (`100100`, generic) + the six rows above
  = 11,289,755 = every event. Nothing was silently dropped.

### What the volume shows

- ~**11,188 brute-force alerts per day** on an internet-facing sensor — real
  evidence for why Level 2 needs aggregation/tuning, not just more rules.
- **5.2%** of successful logins (37,686 / 725,729) followed a brute force, i.e.
  escalated from "noteworthy" to "respond now." That ratio is the kind of triage
  signal a SOC actually uses.

### Honest caveats

- `100112` and `100113` are **precision-targeted**, not catch-alls: of 25,535 file
  downloads in the sample, 553 carried a URL (remote fetch) and 2,082 wrote to
  `authorized_keys`. The rest are benign local writes and are *correctly* not
  alerted — so these are counts, not recall ratios.
- Under bulk replay the logtest timeframe is wall-clock, so the frequency rules
  (`100110`, `100111`) are **count-based** rather than real-time-windowed; their
  counts are an upper bound on what a live manager pacing real timestamps would
  raise. The 100% successful-login figure is unaffected (it is not frequency-based).
- The only schema difference from stock Cowrie was the anonymised IP field, handled
  in the transform. **Zero parse errors across 11.3M events** means no other field
  drift broke decoding — a real portability result for the decoders.

## Resume bullets (real numbers)

- Scored 4 custom Wazuh/MITRE ATT&CK honeypot detection rules against 11.3M events
  of real SSH-honeypot traffic (CyberLab, Zenodo), achieving **100% recall on
  successful-login detection** (725,729 events) with zero parse errors.

  *(Say "4", not "10". The corpus is Cowrie-only, so it contains no Windows or
  Suricata events and cannot exercise rules 5-10. All ten rules are proven to fire
  on live attacks in the lab — that is a separate, weaker claim, and conflating the
  two is the kind of thing an interviewer catches.)*
- Built a streaming evaluation harness that replays an anonymised public honeynet
  corpus through the production rule set in a throwaway Wazuh container, measuring
  per-rule recall against an independent ground-truth count.
- Quantified honeypot alert volume (~11,000 brute-force alerts/day) and the
  brute-force→compromise escalation rate (5.2%), motivating alert-aggregation work.
