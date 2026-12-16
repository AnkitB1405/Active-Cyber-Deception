#!/usr/bin/env bash
# Offline proof for rule 7: bad pcap fires sid 9000001 once, good pcaps stay silent.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
samples="$here/../../samples/suricata"
IMG=jasonish/suricata:8.0.8
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
chmod 777 "$work"

python3 -I "$here/make_pcap.py" "$work/bad.pcap"   198.51.100.7:8000 /test.sh
python3 -I "$here/make_pcap.py" "$work/good1.pcap" 198.51.100.7      /index.html
python3 -I "$here/make_pcap.py" "$work/good2.pcap" archive.ubuntu.com /install.sh

run() { # only acd.rules loaded (-S); -k none because we do not compute NIC-valid checksums
  mkdir "$work/$1"
  # root inside (image config is root-only); chmod so the host user can clean up
  docker run --rm --entrypoint sh -v "$here/rules:/rules:ro" -v "$work:/w" "$IMG" -c \
    "suricata -c /etc/suricata/suricata.yaml -S /rules/acd.rules -k none \
    --set vars.address-groups.HOME_NET='[10.0.0.0/8]' -r /w/$1.pcap -l /w/$1; chmod -R a+rwX /w" >/dev/null 2>&1
}
count() { grep '"event_type":"alert"' "$work/$1/eve.json" | grep -c '"signature_id":9000001' || true; }

for n in bad good1 good2; do run $n; done
[ "$(count bad)" = 1 ]   || { echo "FAIL: bad alerts=$(count bad)"; exit 1; }
[ "$(count good1)" = 0 ] || { echo "FAIL: good1 fired"; exit 1; }
[ "$(count good2)" = 0 ] || { echo "FAIL: good2 fired"; exit 1; }

mkdir -p "$samples"
grep '"event_type":"alert"' "$work/bad/eve.json" | head -1 > "$samples/rule7_bad.json"
grep '"event_type":"http"' "$work/good2/eve.json" | head -1 > "$samples/rule7_good.json"
[ -s "$samples/rule7_bad.json" ] && [ -s "$samples/rule7_good.json" ] || { echo "FAIL: empty sample"; exit 1; }
echo "PASS: bad=1 good1=0 good2=0"
