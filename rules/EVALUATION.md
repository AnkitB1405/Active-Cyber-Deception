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
Re-running the full 293 days with `score_corpus.sh 1` is outstanding. No runtime is
claimed for it: the 21-day sample took about 69 minutes and is roughly 7.4% of the
corpus by size, so the full run is materially longer than the "~10 h" previously
stated here. What it changes cannot be known before it runs.

## Results (21 days, 11,289,755 events, 0 parse errors, 2,738 events/s)

| Rule | Level | Fired | What it caught |
|---|--:|--:|---|
| 100102 | 3 | 688,043 | successful honeypot logins (not preceded by brute force) |
| 100101 | 3 | 1,009,228 | failed logins |
| 100110 | 8 | 234,947 ⚠️ | **brute force** — 5+ failures from one source |
| 100111 | 10 | 37,686 ⚠️ | **login success after brute force** (intrusion confirmed) |
| 100113 | 12 | 2,082 | **SSH key written to `authorized_keys`** (persistence) |
| 100112 | 12 | 553 | **file downloaded from a URL** (ingress tool transfer) |

⚠️ **These two are frequency rules and their replay counts are inflated.** They are what the replay produced, not what a live manager would raise — see "Why the original 5.2% was wrong" below. Recounted on event timestamps, the 100111 condition holds for **4,412** successes, not 37,686.

### Recall

- **Successful-login detection: 725,729 / 725,729 = 100%.** Every successful login
  in the data raised an alert. The **total** is the recall result and is independent
  of event timing; the split between `100102` and `100111` is **not**, because
  `100111` is frequency-based and the replay inflated it (688,043 / 37,686 as
  replayed; approximately 721,317 / 4,412 on event timestamps).

  **Be precise about what this proves.** The rule and the ground-truth count key on
  the same event name, so 100% shows the pipeline lost and misread nothing across
  11.3M events. It does not show the detection is clever.
- The event accounting is exact: 9,317,216 (`100100`, generic) + the six rows above
  = 11,289,755 = every event. Nothing was silently dropped.

### What the volume shows

> **Corrected 2026-12-31.** Two figures previously stated here — "~11,188
> brute-force alerts per day" and "5.2% of successful logins followed a brute
> force" — were **artefacts of bulk replay** and have been withdrawn. The caveat
> that explains why was already in this document (see the note below); the
> headline figures contradicted it. The corrected rate is **0.61%**.

- **0.61%** of successful logins were preceded by five or more failures from the
  same source **within 600 seconds of the events' own timestamps** (4,412 of
  725,729), recounted directly from the corpus on 2026-12-31. Widening the window
  gives 4.33% at one hour and 6.58% at 24 hours — and **91.8%** of successful
  logins came from sources with no failed login anywhere in the sample.
- **Why the original 5.2% was wrong.** Rule `100110`'s 600-second window is
  measured on processing time, not event time. The replay ran at ~2,738 events/s,
  so 600 wall-clock seconds spanned ~1.6M events — roughly three sampled days —
  and with stride 14 those days are a fortnight apart. Failures and logins weeks
  apart were counted as one burst. That 5.2% sits between the true 1-hour (4.33%)
  and 24-hour (6.58%) figures is consistent with that compression, though it is not
  proof of it: a constant-rate replay of the login events at 2,738 events/s with a
  600 s window yields about 7.3%, not 5.2%, so the mechanism explains a figure many
  times too high without reproducing the exact one.
- **The per-day alert volume is withdrawn, not restated.** It has the same defect
  and has not been independently recounted. The qualitative point stands — honeypot
  brute-force volume is high enough that Level 2 needs aggregation and tuning —
  but no number is claimed for it here.

### Honest caveats

- `100112` and `100113` are **precision-targeted**, not catch-alls: of 25,535 file
  downloads in the sample, 553 carried a URL (remote fetch) and 2,082 wrote to
  `authorized_keys`. The rest are file writes **not covered by these two rules** —
  on a honeypot every write is an attacker action, so "benign" would be wrong — and are *correctly* not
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
- Measured per-rule alert volume across the corpus, and documented which figures
  the replay method can and cannot support (see the correction note above).
