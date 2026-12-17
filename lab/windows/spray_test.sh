#!/usr/bin/env bash
# Live test for rule 5 (password spraying, Wazuh 100200) against the lab DC.
#   spray_test.sh [dc_ip]                 dc_ip defaults to 10.10.10.10
#
# Spraying = ONE wrong password tried across MANY accounts, so each account stays
# below its lockout threshold. This makes six deliberately-failing SMB logons from
# this host, one per account, which the DC records as 4625 (logon type 3). Rule 5
# fires when 5+ DIFFERENT accounts fail from the same source IP inside 120s.
#
# Authorized use only: this runs against the owner's own isolated lab DC. It sends
# WRONG passwords on purpose and never logs in to anything. Needs: smbclient.
set -euo pipefail
DC=${1:-10.10.10.10}
WRONG='Wrong-Passw0rd-$(spray-test)'          # not any account's real password
ACCOUNTS=(jsmith svc-sqlbackup administrator sqladmin backup helpdesk)
ts() { date -u +%FT%TZ; }

command -v smbclient >/dev/null || { echo "install smbclient first"; exit 1; }
echo "$(ts) rule-5 spray: ${#ACCOUNTS[@]} accounts against //$DC, one wrong password each"
for u in "${ACCOUNTS[@]}"; do
  echo "$(ts)   try ACD\\$u"
  # -m SMB3, IPC$ is enough to force authentication; failure is expected and ignored
  smbclient -m SMB3 "//$DC/IPC\$" -U "ACD\\${u}%${WRONG}" -c quit >/dev/null 2>&1 || true
done
echo "$(ts) spray: done. Expect Wazuh alert 100200 (T1110.003) within ~1 min."
echo
echo "Check on the manager (acd-wazuh):"
echo "  grep -a '\"id\":\"100200\"' /var/ossec/logs/alerts/alerts.json | tail"
echo "Save the triggering 4625 events as samples/windows/rule5_spray_real.jsonl for the test suite."
