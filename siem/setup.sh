#!/usr/bin/env bash
# One-time prep before `docker compose up -d`: .env with random passwords, TLS certs,
# indexer user hashes, empty log files for the bind mount. Safe to re-run (skips what exists).
set -euo pipefail
cd "$(dirname "$0")"
IMG=wazuh/wazuh-indexer:4.14.11

if [ ! -f .env ]; then
  cp .env.example .env
  for v in INDEXER_PASSWORD DASHBOARD_PASSWORD API_PASSWORD; do
    sed -i "s|^$v=change-me|$v=Aa1-$(openssl rand -hex 12)|" .env
  done
fi
set -a; . ./.env; set +a

if [ ! -f certs/root-ca.pem ]; then
  mkdir -p certs
  # the generator image writes the certs as root; the config volume maps ./config/certs.yml
  docker compose -f - run --rm generator <<COMPOSE
services:
  generator:
    image: wazuh/wazuh-certs-generator:0.0.5
    environment: [CERT_TOOL_VERSION=4.14]
    volumes: ["$PWD/certs:/certificates", "$PWD/config/certs.yml:/config/certs.yml"]
COMPOSE
  # generator leaves dir 0500 and some files owned by uid 999 (manager runs as root, can read them)
  chmod 755 certs; chmod 644 certs/*.pem 2>/dev/null || true
fi

if [ ! -f certs/internal_users.yml ]; then
  hash() { docker run --rm -i -e OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk --entrypoint bash $IMG /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$1" | tail -1 | grep -E "^.2[aby]."; }
  cat > certs/internal_users.yml <<YML
---
_meta: {type: "internalusers", config_version: 2}
admin:
  hash: "$(hash "$INDEXER_PASSWORD")"
  reserved: true
  backend_roles: ["admin"]
  description: "admin"
kibanaserver:
  hash: "$(hash "$DASHBOARD_PASSWORD")"
  reserved: true
  description: "dashboard to indexer"
YML
fi

mkdir -p data/honeypot/cowrie data/honeypot/suricata
touch data/honeypot/cowrie/cowrie.json data/honeypot/suricata/eve.json
echo "ready: docker compose up -d"
