# DC01 setup, runs unattended as SYSTEM. Idempotent: every step checks real state, so it is safe to run again.
# Flow: FirstLogonCommands call it with -Bootstrap (copy files off the ISO, register a startup task) ->
#   stage A (not yet a DC): network, SSH, Sysmon, Wazuh agent, then promote to DC and reboot ->
#   the startup task runs it again -> stage B (is a DC): users, decoys, audit policy, PowerShell logging -> C:\ACD\done.
param([switch]$Bootstrap)
$ErrorActionPreference = 'Stop'
$A = 'C:\ACD'; $F = "$A\files"; $Log = "$A\setup.log"
function Log($m) { "$(Get-Date -Format s) $m" | Out-File $Log -Append -Encoding utf8 }
New-Item -ItemType Directory -Force $F | Out-Null

if ($Bootstrap) {
  Copy-Item "$PSScriptRoot\*" $F -Recurse -Force
  Register-ScheduledTask -TaskName ACD-Setup -Force -User SYSTEM -RunLevel Highest `
    -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -ExecutionPolicy Bypass -File $F\setup.ps1") `
    -Trigger (New-ScheduledTaskTrigger -AtStartup) | Out-Null
  Log 'bootstrap: files copied, startup task registered'
}
if (Test-Path "$A\done") { exit 0 }
. "$F\config.ps1"   # passwords and pinned hashes, rendered by build_dc.sh
function Sec($s) { ConvertTo-SecureString $s -AsPlainText -Force }
function CheckHash($file, $want) {
  $got = (Get-FileHash $file -Algorithm SHA256).Hash
  if ($got -ne $want) { throw "hash mismatch for $file ($got)" }
}

try {
  $role = (Get-CimInstance Win32_ComputerSystem).DomainRole   # 4/5 = domain controller
  Log "start, DomainRole=$role"

  if ($role -lt 4) {
    # ---- stage A ----
    # 1. static IP on the NIC with our fixed MAC; no gateway (LAB is host-only); DNS points at itself (it becomes the DNS server)
    $nic = Get-NetAdapter | Where-Object { $_.MacAddress -eq '00-50-56-2A-10-10' }
    if (-not (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.10.10.10 -ErrorAction SilentlyContinue)) {
      Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
      Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
      New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 10.10.10.10 -PrefixLength 24 | Out-Null
    }
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 127.0.0.1
    Log 'network done'

    # 2. OpenSSH: key-only, reachable from the VMware host only
    if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
      Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null   # needs Windows Update; 2025 normally ships it
    }
    Set-Service sshd -StartupType Automatic
    Start-Service sshd                       # first start generates host keys and sshd_config
    $cfg = 'C:\ProgramData\ssh\sshd_config'
    if (-not (Select-String -Path $cfg -Pattern '^PasswordAuthentication no' -Quiet)) {
      # global directives must come before the "Match Group administrators" block, so prepend
      (@('PasswordAuthentication no') + (Get-Content $cfg)) | Set-Content $cfg -Encoding ascii
    }
    $ak = 'C:\ProgramData\ssh\administrators_authorized_keys'   # admins' keys live here, not in ~\.ssh
    Copy-Item "$F\acd_lab.pub" $ak -Force
    icacls $ak /inheritance:r /grant '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null   # sshd rejects the file if others can write it
    New-ItemProperty HKLM:\SOFTWARE\OpenSSH -Name DefaultShell -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force | Out-Null
    Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Remove-NetFirewallRule   # the stock rule allows everyone
    if (-not (Get-NetFirewallRule -Name ACD-SSH -ErrorAction SilentlyContinue)) {
      New-NetFirewallRule -Name ACD-SSH -DisplayName 'ACD SSH from host' -Direction Inbound -Protocol TCP -LocalPort 22 -RemoteAddress 10.10.10.1 -Profile Any -Action Allow | Out-Null
      New-NetFirewallRule -Name ACD-ICMP -DisplayName 'ACD ping from LAB' -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -RemoteAddress 10.10.10.0/24 -Profile Any -Action Allow | Out-Null
    }
    Restart-Service sshd
    Log 'ssh done'

    # 3. Sysmon with a pinned config
    CheckHash "$F\sysmon64.exe" $SysmonSha; CheckHash "$F\sysmonconfig.xml" $SysmonCfgSha
    if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) { & "$F\sysmon64.exe" -accepteula -i "$F\sysmonconfig.xml" | Out-Null }
    Log 'sysmon done'

    # 4. Wazuh agent: enrols itself with the manager on 1515, then talks on 1514
    CheckHash "$F\wazuh-agent.msi" $WazuhSha
    if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
      $p = Start-Process msiexec -Wait -PassThru -ArgumentList "/i `"$F\wazuh-agent.msi`" /q WAZUH_MANAGER=10.10.10.5 WAZUH_REGISTRATION_SERVER=10.10.10.5 WAZUH_AGENT_NAME=DC01"
      if ($p.ExitCode -ne 0) { throw "wazuh msi exit $($p.ExitCode)" }
    }
    $oc = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
    $xml = Get-Content $oc -Raw
    $add = ''
    foreach ($ch in 'Security', 'System', 'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-PowerShell/Operational') {
      if ($xml -notmatch [regex]::Escape("<location>$ch</location>")) {
        $add += "  <localfile>`n    <location>$ch</location>`n    <log_format>eventchannel</log_format>`n  </localfile>`n"
      }
    }
    # the stock Security query DROPS 4663 (file access), which is exactly the decoy-file event; keep only the noisy ones out
    $xml = [regex]::Replace($xml, '(?s)<query>[^<]*EventID != 4663[^<]*</query>', '<query>Event/System[EventID != 5145 and EventID != 5156 and EventID != 5447]</query>')
    if ($add -or $xml -ne (Get-Content $oc -Raw)) {
      $i = $xml.LastIndexOf('</ossec_config>')
      [IO.File]::WriteAllText($oc, $xml.Insert($i, $add), (New-Object Text.UTF8Encoding $false))
    }
    Set-Service WazuhSvc -StartupType Automatic
    Restart-Service WazuhSvc
    Log 'wazuh done'

    # 5. promote: new forest acd.lab. The Administrator password becomes the domain admin's; DSRM uses the same one.
    Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null
    Log 'promoting (reboots)'
    Install-ADDSForest -DomainName acd.lab -DomainNetbiosName ACD -InstallDns -SafeModeAdministratorPassword (Sec $AdminPw) -Force -NoRebootOnCompletion:$false | Out-Null
    exit 0
  }

  # ---- stage B: now a DC ----
  for ($i = 0; $i -lt 60; $i++) { try { Get-ADDomain | Out-Null; break } catch { Start-Sleep 15 } }   # AD Web Services start late
  Get-ADDomain | Out-Null
  Log 'AD is up'

  # users: one normal, one decoy that looks like a forgotten legacy service account
  if (-not (Get-ADUser -Filter "SamAccountName -eq 'jsmith'")) {
    New-ADUser -Name jsmith -SamAccountName jsmith -UserPrincipalName jsmith@acd.lab -GivenName John -Surname Smith -DisplayName 'John Smith' `
      -AccountPassword (Sec $JsmithPw) -Enabled $true -PasswordNeverExpires $true
  }
  if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc-sqlbackup'")) {
    New-ADUser -Name svc-sqlbackup -SamAccountName svc-sqlbackup -UserPrincipalName svc-sqlbackup@acd.lab `
      -Description 'Legacy SQL backup service - DO NOT USE (decommissioned, replaced by sql02)' `
      -AccountPassword (Sec $SvcPw) -Enabled $true -PasswordNeverExpires $true
  }
  Set-ADUser svc-sqlbackup -ServicePrincipalNames @{ Add = 'MSSQLSvc/sql01.acd.lab:1433' }   # the SPN is what makes it Kerberoastable
  Log 'users done'

  # decoy file + share + SACL (the audit entry that makes a Read write event 4663)
  $dir = 'C:\Shares\IT'; $file = "$dir\admin-passwords.xlsx"
  New-Item -ItemType Directory -Force $dir | Out-Null
  if (-not (Test-Path $file)) { # not a real workbook: a "PK" zip header plus filler is enough to look like one in a listing
    $b = New-Object byte[] 18432; (New-Object Random).NextBytes($b); $b[0] = 0x50; $b[1] = 0x4B; $b[2] = 3; $b[3] = 4
    [IO.File]::WriteAllBytes($file, $b)
  }
  icacls $dir /grant 'ACD\Domain Users:(OI)(CI)R' | Out-Null
  if (-not (Get-SmbShare -Name IT -ErrorAction SilentlyContinue)) { New-SmbShare -Name IT -Path $dir -ReadAccess 'ACD\Domain Users' -FullAccess 'Administrators' | Out-Null }
  $acl = Get-Acl $file -Audit
  $acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule('Everyone', 'ReadData', 'Success')))
  Set-Acl $file $acl
  Log 'decoy file done'

  # audit policy, set after promotion so nothing from the DC promotion can reset it
  foreach ($s in 'Logon', 'Logoff', 'Kerberos Service Ticket Operations', 'Kerberos Authentication Service', 'User Account Management', 'Security Group Management', 'Audit Policy Change') {
    auditpol /set /subcategory:"$s" /success:enable /failure:enable | Out-Null
  }
  foreach ($s in 'File System', 'Process Creation') { auditpol /set /subcategory:"$s" /success:enable | Out-Null }
  reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f | Out-Null   # 4688 carries the command line
  wevtutil sl Security /ms:536870912   # 512 MB: an attacker's noise should not roll the evidence over
  $sb = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'   # event 4104
  New-Item $sb -Force | Out-Null; Set-ItemProperty $sb -Name EnableScriptBlockLogging -Value 1 -Type DWord
  Log 'audit + logging done'

  Set-Content "$A\done" (Get-Date -Format s)
  Log 'ALL DONE'
} catch {
  Log "ERROR: $($_ | Out-String)"
  exit 1
}
