#!/usr/bin/env bash
# Prove DC01 works: static checks over SSH, agent check on the manager, then a LIVE detection run.
#   bash lab/windows/test_dc.sh
# Snapshots the VM as clean-baseline BEFORE the live part (if absent) and reverts to it AFTER, so the baseline stays clean.
set -uo pipefail
SECRETS=$(cd "$(dirname "$0")/.." && pwd)/.secrets
KEY=$SECRETS/acd_lab
LAB=$(cd "$(dirname "$0")/.." && pwd); [ -f "$LAB/local.env" ] && . "$LAB/local.env"
VMX=${ACD_ROOT:-$HOME/acd-lab}/vms/acd-dc01/acd-dc01.vmx
O=(-i "$KEY" -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
dc()  { ssh "${O[@]}" Administrator@10.10.10.10 "$@"; }
mgr() { ssh "${O[@]}" acd@10.10.10.5 "$@"; }
fail=0
check() { # description, command that must print "True"
  local d=$1; shift
  if [ "$("$@" 2>/dev/null | tr -d '\r\n ')" = True ]; then echo "PASS  $d"; else echo "FAIL  $d"; fail=$((fail+1)); fi
}

echo "== static checks =="
check "domain acd.lab exists (NetBIOS ACD)" dc '(Get-ADDomain acd.lab).NetBIOSName -eq "ACD"'
check "DC01 is a domain controller" dc '(Get-ADDomainController).HostName -like "DC01*"'
check "DNS answers for dc01.acd.lab" dc '[bool](Resolve-DnsName dc01.acd.lab -Server 127.0.0.1 -Type A)'
check "svc-sqlbackup has the decoy SPN" dc '(Get-ADUser svc-sqlbackup -Properties ServicePrincipalName).ServicePrincipalName -contains "MSSQLSvc/sql01.acd.lab:1433"'
check "jsmith exists and is enabled" dc '(Get-ADUser jsmith).Enabled'
check "decoy file SACL has a Read audit entry" dc '[bool]((Get-Acl C:\Shares\IT\admin-passwords.xlsx -Audit).Audit | Where-Object { $_.FileSystemRights -match "ReadData" -and $_.AuditFlags -match "Success" })'
check "share IT grants Domain Users read" dc '[bool](Get-SmbShareAccess IT | Where-Object { $_.AccountName -like "*Domain Users" -and $_.AccessRight -eq "Read" })'
for s in "Logon" "Logoff" "Kerberos Service Ticket Operations" "Kerberos Authentication Service" "File System" "Process Creation" "User Account Management" "Audit Policy Change"; do
  check "auditpol: $s" dc "(auditpol /get /subcategory:'$s' /r | Select-String 'Success') -ne \$null"
done
check "Security log >= 512 MB" dc '(Get-WinEvent -ListLog Security).MaximumSizeInBytes -ge 536870912'
check "PowerShell script block logging on" dc '(Get-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging).EnableScriptBlockLogging -eq 1'
check "Sysmon service running" dc '(Get-Service Sysmon64).Status -eq "Running"'
check "Wazuh agent service running" dc '(Get-Service WazuhSvc).Status -eq "Running"'

echo "== manager =="
ok=0; for _ in $(seq 12); do   # after a snapshot revert the agent needs a minute to reconnect
  mgr 'sudo docker exec $(sudo docker ps --format "{{.Names}}" | grep manager) /var/ossec/bin/agent_control -l' | tr -d '\r' | grep -q 'Name: DC01.*Active$' && { ok=1; break; }; sleep 10; done
if [ $ok = 1 ]; then echo "PASS  agent DC01 Active"; else echo "FAIL  agent DC01 Active"; fail=$((fail+1)); fi

echo "== live detection =="
dc "Set-Date '$(date -u '+%Y-%m-%d %H:%M:%S')'" >/dev/null   # after a snapshot revert the guest clock is stale (no VMware Tools to resync it)
vmrun -T ws listSnapshots "$VMX" | grep -qx clean-baseline || vmrun -T ws snapshot "$VMX" clean-baseline
CONT=$(mgr 'sudo docker ps --format "{{.Names}}" | grep manager')
AL=/var/ossec/logs/alerts/alerts.json
before=$(mgr "sudo docker exec $CONT sh -c 'wc -l < $AL'")   # only alerts after this line count as this run's
# What the "attacker" does, run as Administrator through a scheduled task: an SSH logon has no Kerberos
# credentials, so a ticket request from the SSH session itself would fail. The task logs on with the password.
ENC=$(printf 'Write-Output acd-test' | iconv -t UTF-16LE | base64 -w0)
LIVE=$(mktemp); trap 'rm -f "$LIVE"' EXIT
cat > "$LIVE" <<EOF
klist purge | Out-Null
Add-Type -AssemblyName System.IdentityModel
New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList 'MSSQLSvc/sql01.acd.lab:1433' | Out-Null
Get-Content C:\Shares\IT\admin-passwords.xlsx -Encoding Byte -TotalCount 16 | Out-Null
# via cmd.exe: stock rule 92057 claims any powershell started BY powershell, which would shadow 100201
cmd /c powershell -NoProfile -EncodedCommand $ENC
EOF
scp "${O[@]}" "$LIVE" Administrator@10.10.10.10:C:/ACD/live.ps1
PW=$(<"$SECRETS/dc_admin_password")
dc "\$a = New-ScheduledTaskAction powershell.exe '-NoProfile -File C:\ACD\live.ps1'; Register-ScheduledTask ACDLive -Action \$a -User 'ACD\Administrator' -Password '$PW' -RunLevel Highest -Force | Out-Null; Start-ScheduledTask ACDLive; Start-Sleep 5; while ((Get-ScheduledTask ACDLive).State -eq 'Running') { Start-Sleep 2 }; Unregister-ScheduledTask ACDLive -Confirm:\$false"
sleep 20   # let the agent ship the events before the evidence is wiped
dc 'wevtutil cl Security'   # LAST: the log clear is itself the 1102 event
sleep 30
alerts=$(mgr "sudo docker exec $CONT tail -n +$((before+1)) $AL")
for r in 100300 100301 100201 100202; do
  if grep -q "\"id\":\"$r\"" <<<"$alerts"; then echo "PASS  rule $r fired"; else echo "FAIL  rule $r did not fire"; fail=$((fail+1)); fi
done
vmrun -T ws revertToSnapshot "$VMX" clean-baseline && vmrun -T ws start "$VMX" nogui 2>/dev/null; echo "reverted to clean-baseline"
echo "failures: $fail"; exit $((fail>0))
