#!/usr/bin/env bash
# Score the Wazuh Cowrie rules against the CyberLab corpus (Zenodo 3687527).
#
# Each day is flattened by cyberlab_to_ndjson.py (session-array -> flat Cowrie
# events, src_ip_identifier hash -> src_ip) and streamed through the ACTUAL rules
# in a throwaway wazuh-manager container by eval_dataset.py.
#
# Usage:  score_corpus.sh [stride]
#   stride 1   = every day (full corpus, ~10 h)
#   stride 14  = every 14th day (~21-day representative sample, ~50 min)  [default]
#
# Caveats (documented in the write-up):
#   - IPs in CyberLab are anonymised to a consistent hash; mapped 1:1 into src_ip.
#   - All sampled days are replayed in one logtest session, so frequency-rule
#     counts (brute force, spray) are count-based, not real-time-windowed.
set -euo pipefail
here="$(cd "$(dirname "$0")/../.." && pwd)"
. "$here/lab/local.env"
D="$ACD_ROOT/datasets/cyberlab"
OUT="$ACD_ROOT/datasets/_eval"; mkdir -p "$OUT"
stride="${1:-14}"

mapfile -t ALL < <(ls -1 "$D"/*.json.gz | sort)
SAMPLE=()
for i in "${!ALL[@]}"; do (( i % stride == 0 )) && SAMPLE+=("${ALL[$i]}"); done
echo "corpus: ${#ALL[@]} days available; scoring ${#SAMPLE[@]} day(s) (stride $stride)"
printf '%s\n' "${SAMPLE[@]##*/}" | sed 's/^/  /'

echo "== transform =="
python3 -I "$here/rules/test_support/cyberlab_to_ndjson.py" "${SAMPLE[@]}" \
    2>"$OUT/transform.err" | gzip -c > "$OUT/corpus.jsonl.gz"
cat "$OUT/transform.err"

echo "== score =="
python3 -I "$here/rules/eval_dataset.py" --log-format json \
    --location /var/ossec/logs/honeypot/cowrie.json --truth cowrie \
    "$OUT/corpus.jsonl.gz" | tee "$OUT/score_stride${stride}.txt"
echo "== saved: $OUT/score_stride${stride}.txt =="
