#!/usr/bin/env bash
# Phase 1, steps 2-3: configure the server. Run as root ON THE SERVER, from /opt/honeypot.
#
#   sudo ./server_setup.sh prepare  <admin_port> "<lab pull public key>"
#       packages, log-pull user, admin SSH on BOTH 22 and <admin_port>, data dirs, stack up
#       on port 2222 (not 22 yet: real sshd still holds 22).
#   (now, from the laptop, open a NEW session on <admin_port> and keep the old one open)
#   sudo ./server_setup.sh finalize <admin_port>
#       real sshd leaves 22, Cowrie takes it.
#
# Order matters: at no point is there zero working admin path. Break-glass if locked out:
#   az vm run-command invoke -g acd-honeypot -n srv-db01 --command-id RunShellScript --scripts "..."
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
cmd=${1:?prepare|finalize}; port=${2:?admin port}
[[ $port =~ ^[0-9]+$ ]] && (( port >= 1024 && port <= 65535 && port != 2222 )) || { echo "bad port"; exit 1; }
dropin=/etc/ssh/sshd_config.d/10-acd.conf

sshd_conf() { # $@ = ports
  { for p in "$@"; do echo "Port $p"; done
    cat <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers acdadmin logpull
X11Forwarding no
MaxAuthTries 3
EOF
  } > "$dropin.new"
  [ ! -e "$dropin" ] || cp "$dropin" "$dropin.bak"
  mv "$dropin.new" "$dropin"
  if ! sshd -t; then                       # never restart on a bad config: roll back
    if [ -e "$dropin.bak" ]; then mv "$dropin.bak" "$dropin"; else rm -f "$dropin"; fi
    echo "sshd config invalid, rolled back"; exit 1
  fi
  # Ubuntu 24.04 starts sshd via ssh.socket; its generator rebuilds the listen ports from
  # the Port lines on daemon-reload. KillMode=process keeps open sessions alive across this.
  systemctl daemon-reload
  systemctl stop ssh.service ssh.socket
  systemctl start ssh.socket ssh.service
  ss -ltnp | grep -E 'sshd|systemd' || true
}

case $cmd in
prepare)
  pub=${3:?lab pull public key}
  [[ $pub == ssh-ed25519\ * ]] || { echo "expected an ssh-ed25519 public key"; exit 1; }
  apt-get update -q
  DEBIAN_FRONTEND=noninteractive apt-get install -yq docker.io docker-compose-v2 rsync
  systemctl enable --now docker
  command -v rrsync >/dev/null || { echo "rrsync missing from the rsync package"; exit 1; }

  # Log-pull user: no password, and its only key can do nothing but read data/logs.
  id logpull >/dev/null 2>&1 || useradd -m -s /bin/sh logpull
  install -d -m 700 -o logpull -g logpull ~logpull/.ssh
  echo "restrict,command=\"$(command -v rrsync) -ro /opt/honeypot/data/logs\" $pub" > ~logpull/.ssh/authorized_keys
  chown logpull:logpull ~logpull/.ssh/authorized_keys; chmod 600 ~logpull/.ssh/authorized_keys

  # logs/: readable by logpull. evidence/: Cowrie (uid 999) only, never pulled.
  install -d -m 755 data data/logs data/logs/suricata
  install -d -m 755 -o 999 -g 999 data/logs/cowrie
  install -d -m 700 -o 999 -g 999 data/evidence data/evidence/cowrie data/evidence/cowrie/downloads data/evidence/cowrie/tty
  install -d -m 755 data/suricata-lib

  [ -f .env ] || { echo ".env missing: copy .env.example and set HOME_NET (ip -4 -br addr show eth0)"; exit 1; }
  sshd_conf 22 "$port"
  # Cowrie on 2222 until finalize, because the real sshd still holds 22
  COWRIE_PORT=2222 docker compose up -d
  echo "NEXT: from the laptop, ssh -p $port acdadmin@<ip> in a NEW terminal. If it works: finalize."
  ;;
finalize)
  sshd_conf "$port"
  sed -i 's/^COWRIE_PORT=.*/COWRIE_PORT=22/' .env
  docker compose up -d
  ss -ltnp | grep -E ':22 |:2222 ' || true
  sleep 20   # let Suricata create eve.json
  for f in data/logs/cowrie/cowrie.json data/logs/suricata/eve.json; do
    sudo -u logpull test -r "$f" && echo "logpull can read $f" || echo "WARN: logpull cannot read $f (fix its mode before Phase 2)"
  done
  sudo -u logpull test -r data/evidence/cowrie && echo "WARN: logpull can read evidence/" || echo "evidence/ closed to logpull: ok"
  echo "Cowrie now on 22. Open NSG 22 to the internet (DEPLOY.md step 4); the clock starts."
  ;;
*) echo "prepare|finalize"; exit 1;;
esac
