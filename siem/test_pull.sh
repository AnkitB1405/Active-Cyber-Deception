#!/usr/bin/env bash
# Rotation simulation: fake server dir -> pull_logs.sh (same rsync flags) -> compare with what the server logged.
set -euo pipefail
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
S=$T/server L=$T/laptop; mkdir -p $S/cowrie $S/suricata
export PULL_SRC=$S DATA_DIR=$L
P=$(dirname "$(readlink -f "$0")")/pull_logs.sh
OUT=$L/honeypot/cowrie/cowrie.json; n=0
add() { for _ in $(seq $1); do n=$((n+1)); echo "{\"n\":$n}" >> $S/cowrie/cowrie.json; echo "{\"n\":$n}" >> $T/expected; done; }
rotate() { mv $S/cowrie/cowrie.json $S/cowrie/cowrie.json.$1; }
check() {
  cmp -s $OUT $T/expected || { echo "FAIL $1: pulled $(wc -l <$OUT) lines, server logged $(wc -l <$T/expected)"; exit 1; }
  [ "$(stat -c %i $OUT)" = "${ino:=$(stat -c %i $OUT)}" ] || { echo "FAIL $1: file replaced"; exit 1; }
  echo "ok   $1: $(wc -l <$OUT) lines (server $(wc -l <$T/expected)), no dups, same inode"
}
: > $T/expected
add 5;  $P; check "first pull"
        $P; check "repeat pull, nothing new"
add 3;  $P; check "append"
printf '{"n":' >> $S/cowrie/cowrie.json; $P                      # half-written line must be held back
cmp -s $OUT $T/expected || { echo "FAIL partial line leaked"; exit 1; }
n=$((n+1)); echo "$n}" >> $S/cowrie/cowrie.json; echo "{\"n\":$n}" >> $T/expected
        $P; check "partial line completed later"
add 2; rotate 2026-12-01; add 4; $P; check "rotation between pulls"
add 2;  $P; check "append after rotation"
add 3; rotate 2026-12-02; add 2; rotate 2026-12-03; add 6; rotate 2026-12-04; add 1
        $P; check "laptop off: 3 rotations in one backlog"
        $P; check "repeat after backlog"
echo "$(wc -l <$OUT) lines expected and pulled; test_pull PASS"
