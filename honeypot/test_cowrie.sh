#!/usr/bin/env bash
# Drives 5 attack scenarios at a local Cowrie and writes sanitised samples/cowrie/<scenario>.json
set -euo pipefail
cd "$(dirname "$0")"
export COWRIE_PORT=2222
export HOME_NET="[127.0.0.1/32]"  # only to satisfy compose interpolation; the test starts cowrie alone
# Cowrie's wget refuses private/loopback/doc ranges (anti-SSRF, no config switch, and we keep it).
# So the test network uses a globally-routable-looking subnet (11.77.0.0/24); it is a local bridge,
# traffic never leaves the host.
OV=$(mktemp)
printf 'networks:\n  default:\n    ipam:\n      config:\n        - subnet: 11.77.0.0/24\n' > "$OV"
DC="docker compose -f docker-compose.yml -f $OV"
LOG=data/logs/cowrie/cowrie.json
WEB=$(mktemp -d); HTTP_PID=
cleanup() { [ -n "$HTTP_PID" ] && kill "$HTTP_PID" 2>/dev/null || true; rm -rf "$WEB"; $DC down >/dev/null 2>&1 || true; rm -f "$OV"; }
trap cleanup EXIT

# fresh state; container user is uid 999, so the (gitignored) data dirs must be writable by it
rm -rf data/logs/cowrie data/evidence/cowrie; mkdir -p data/logs/cowrie data/evidence/cowrie/downloads data/evidence/cowrie/tty; chmod -R 777 data/logs/cowrie data/evidence/cowrie  # the bind mount hides the image's own downloads/ and tty/ dirs
$DC up -d >/dev/null
GW=$(docker network inspect honeypot_default -f '{{(index .IPAM.Config 0).Gateway}}')
sleep 5

echo 'echo sample' > "$WEB/test.sh"
python3 -m http.server 8000 --directory "$WEB" --bind 0.0.0.0 >/dev/null 2>&1 & HTTP_PID=$!
sleep 1

SSH="ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 -o PubkeyAuthentication=no -p $COWRIE_PORT"
login() { # user pass [command...]; stdin carries the shell input
  SSHPASS="$2" sshpass -e $SSH -tt "$1@127.0.0.1" "${@:3}" || true; }

mark() { wc -l < "$LOG"; }   # line count before a scenario = where its events start
declare -A START END

run() { START[$1]=$(mark); "$1"; sleep 1; END[$1]=$(mark); }

bruteforce_success() {
  for i in 1 2 3 4 5 6; do login root "wrong$i" </dev/null; done
  printf 'uname -a; cat /etc/passwd; exit\n' | login root admin123
}
download() { printf 'wget http://%s:8000/test.sh\nexit\n' "$GW" | login root admin123; }
ssh_key() {
  printf '%s\n' 'mkdir -p ~/.ssh; echo "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDtest acd-sample" >> ~/.ssh/authorized_keys' exit | login root admin123; }
normal_login() { printf 'ls\nexit\n' | login ubuntu ubuntu; }
few_failures() { for i in 1 2; do login root "wrong$i" </dev/null; done; }

SCEN="bruteforce_success download ssh_key normal_login few_failures"
for s in $SCEN; do run "$s"; done

mkdir -p ../samples/cowrie
for s in $SCEN; do
  case $s in normal_login|few_failures) IP=198.51.100.20;; *) IP=203.0.113.10;; esac
  # text swap only (JSON structure untouched). Source IP == docker gateway == the URL host, so swap URLs first.
  sed -n "$((START[$s]+1)),${END[$s]}p" "$LOG" | sed "s#http://$GW#http://198.51.100.7#g; s/$GW/$IP/g; s/11\\.77\\.0\\.2/192.0.2.5/g; s/SSH-2\.0-OpenSSH_[^\"]*/SSH-2.0-OpenSSH_9.6p1/g" > "../samples/cowrie/$s.json"
  echo "== $s"; python3 -c 'import sys,json,collections as c;print(dict(c.Counter(json.loads(l)["eventid"] for l in sys.stdin)))' < "../samples/cowrie/$s.json"
done
grep -q cowrie.session.file_download ../samples/cowrie/download.json || { echo "FAIL: no file_download event"; exit 1; }
echo OK
