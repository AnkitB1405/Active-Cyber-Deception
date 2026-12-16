#!/usr/bin/env bash
# Pull honeypot logs and append only the NEW complete lines to the files Wazuh tails.
# rsync output is never read by Wazuh directly: rsync replaces/rewrites files, which Wazuh would
# see as a new or truncated file and re-read from byte 0 (duplicates). See README "Design".
# Env (from .env): HONEYPOT_HOST/PORT/USER/KEY. Test hooks: PULL_SRC (local dir instead of ssh), DATA_DIR.
set -euo pipefail
cd "$(dirname "$0")"
[ -f .env ] && { set -a; . ./.env; set +a; }
DATA=${DATA_DIR:-$PWD/data}
mkdir -p "$DATA"/{mirror,state,honeypot}/{cowrie,suricata}
exec 9>"$DATA/.lock"; flock -n 9 || { echo "previous pull still running"; exit 0; }

fetch() { # $1 remote dir (relative to the rrsync root), $2 name under mirror/, $3 file prefix
  local opts=(-az --include="$3" --include="$3.*" --exclude='*')
  if [ -n "${PULL_SRC:-}" ]; then
    rsync "${opts[@]}" "$PULL_SRC/$1/" "$DATA/mirror/$2/"
  else
    rsync "${opts[@]}" -e "ssh -p $HONEYPOT_PORT -i $HONEYPOT_KEY -o IdentitiesOnly=yes -o BatchMode=yes" \
      "$HONEYPOT_USER@$HONEYPOT_HOST:$1/" "$DATA/mirror/$2/"
  fi
}

# Append bytes [saved offset, EOF) of $1 to $2, cutting off a trailing half-written line. $3 = state file.
ingest() {
  local f=$1 out=$2 st=$3 off size n partial chunk
  off=$(cat "$st" 2>/dev/null || echo 0); size=$(stat -c %s "$f")
  if [ "$size" -lt "$off" ]; then echo "WARN: $f shrank ($size < $off), skipped" >&2; return; fi
  [ "$size" -gt "$off" ] || return 0
  chunk=$(mktemp)
  tail -c +$((off + 1)) "$f" > "$chunk"; n=$(wc -c < "$chunk"); partial=0
  [ -z "$(tail -c1 "$chunk" | tr -d '\n')" ] || partial=$(tail -n1 "$chunk" | wc -c)
  head -c $((n - partial)) "$chunk" >> "$out"
  echo $((off + n - partial)) > "$st.tmp" && mv "$st.tmp" "$st"   # offset saved after the append
  rm -f "$chunk"
}

# $1 dir name, $2 live file name (cowrie.json / eve.json)
stream() {
  local d=$1 live=$2 out="$DATA/honeypot/$1/$2" f b
  for f in "$DATA/mirror/$d/$live".[0-9]*; do   # rotated files, oldest first (YYYY-MM-DD sorts)
    [ -e "$f" ] || continue; b=$(basename "$f")
    # first rotated file we have not seen is yesterday's live file: carry the live offset over
    [ -e "$DATA/state/$d/$b" ] || { [ ! -e "$DATA/state/$d/$live" ] || mv "$DATA/state/$d/$live" "$DATA/state/$d/$b"; }
    ingest "$f" "$out" "$DATA/state/$d/$b"
  done
  [ ! -e "$DATA/mirror/$d/$live" ] || ingest "$DATA/mirror/$d/$live" "$out" "$DATA/state/$d/$live"
}

fetch cowrie cowrie cowrie.json
fetch suricata suricata eve.json
stream cowrie cowrie.json
stream suricata eve.json
