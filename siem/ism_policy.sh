#!/usr/bin/env bash
# Delete wazuh-alerts-* indices after 30 days. Run once after the stack is up (re-run is harmless).
# ism_template attaches the policy to every future daily index; the second call covers existing ones.
set -euo pipefail
cd "$(dirname "$0")"; set -a; . ./.env; set +a
C=(curl -ksf -u "admin:$INDEXER_PASSWORD" -H 'Content-Type: application/json')
"${C[@]}" -X PUT https://127.0.0.1:9200/_plugins/_ism/policies/wazuh-alerts-30d -d '{"policy":{
 "description":"delete alerts after 30d","default_state":"hot",
 "states":[{"name":"hot","actions":[],"transitions":[{"state_name":"delete","conditions":{"min_index_age":"30d"}}]},
           {"name":"delete","actions":[{"delete":{}}],"transitions":[]}],
 "ism_template":[{"index_patterns":["wazuh-alerts-*"],"priority":100}]}}' >/dev/null 2>&1 || echo "policy exists, kept"
"${C[@]}" -X POST 'https://127.0.0.1:9200/_plugins/_ism/add/wazuh-alerts-*' -d '{"policy_id":"wazuh-alerts-30d"}'
echo
