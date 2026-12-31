# Active Cyber Deception: full documentation

Everything about the lab in one file: what it is, how each part works, why it was built this way, how to rebuild it, how it was tested, and what broke along the way.

**Contents**
1. [The idea](#1-the-idea)
2. [Architecture](#2-architecture)
3. [The honeypot: Cowrie and Suricata](#3-the-honeypot-cowrie-and-suricata)
4. [The SIEM: Wazuh, and how logs get there](#4-the-siem-wazuh-and-how-logs-get-there)
5. [The Windows domain and the decoys](#5-the-windows-domain-and-the-decoys)
6. [Isolation and firewalls](#6-isolation-and-firewalls)
7. [Detection rules](#7-detection-rules)
8. [MITRE ATT&CK mapping](#8-mitre-attck-mapping)
9. [Building the lab](#9-building-the-lab)
10. [Testing and results](#10-testing-and-results)
11. [What broke, and what it taught](#11-what-broke-and-what-it-taught)
12. [Validation against public datasets](#12-validation-against-public-datasets)
13. [Limitations and next steps](#13-limitations-and-next-steps)

---

## 1. The idea

Most detection rules have to tell malicious activity apart from normal activity that looks similar, which means tuning and false positives. **Deception flips that.** You plant things that no legitimate user has any reason to touch, so the first touch *is* the signal:

- **A honeypot.** A fake SSH server. Nobody legitimate logs in to it, so every connection is hostile, and the attacker reveals their passwords, commands and tools.
- **A decoy account.** `svc-sqlbackup` looks like a real, old SQL service account with a service principal name (SPN). No real service uses it, so a Kerberos ticket request for it means someone is Kerberoasting.
- **A decoy file.** `admin-passwords.xlsx` on an IT share. No real job requires opening it.

All three feed one SIEM, where alerts are triaged the way a SOC analyst would: alert, then evidence, then verdict, then response.

## 2. Architecture

Four virtual machines in VMware Workstation, on two isolated host-only networks plus NAT. Each is built from code (section 9).

```
                     DMZ  10.20.20.0/24 (vmnet3)                    LAB  10.10.10.0/24 (vmnet2)

  +------------------+        +-----------------------+   pull    +-------------------------+
  | acd-attacker     | -----> | acd-honeypot          | <-------- | acd-wazuh               |
  | 10.20.20.66      |  :22   | 10.20.20.10           |  :22222   | 10.20.20.5 / 10.10.10.5 |
  | nmap, hydra,     |        |  Cowrie  :22 (fake)   |  read-only|  manager, indexer,      |
  | attack scripts   |        |  Suricata (IDS)       |  rsync    |  dashboard (Docker)     |
  +------------------+        |  admin SSH :22222     |           +-------------------------+
                              +-----------------------+                     ^  agent :1514
                                 | NAT: web only (80/443)                   |
                                 v                                +-------------------------+
                             internet                             | acd-dc01  10.10.10.10   |
                                                                  |  Windows Server 2025 DC |
                                                                  |  acd.lab, Sysmon        |
                                                                  |  decoy SPN + decoy file |
                                                                  +-------------------------+
```

| VM | OS | vCPU / RAM / disk | Role |
|---|---|---|---|
| `acd-honeypot` | Ubuntu 24.04 | 2 / 3 GB / 20 GB | Cowrie and Suricata in Docker. Assumed compromised. |
| `acd-wazuh` | Ubuntu 24.04 | 4 / 6 GB / 50 GB | Wazuh 4.14.11 single node in Docker. The SOC console. |
| `acd-attacker` | Ubuntu 24.04 | 1 / 1.5 GB / 12 GB | Repeatable attack scenarios (`attack all`). |
| `acd-dc01` | Windows Server 2025 (eval) | 2 / 4 GB / 60 GB | Domain controller for `acd.lab`, with the decoys. |

**Why VMs and containers together.** A VM is a machine; a container is a packaged app running on a machine. Separate VMs give separate network segments, so "the honeypot cannot reach the SIEM" is enforced by firewalls between machines rather than by trust. Containers give pinned, identical versions of Cowrie, Suricata and Wazuh on every rebuild. Real infrastructure looks the same: servers running containers.

**Why two networks.** The DMZ holds the untrusted side (attacker and honeypot). The LAB holds the trusted side (SIEM and domain). Wazuh is the only machine on both, and its DMZ leg accepts nothing new (section 6).

## 3. The honeypot: Cowrie and Suricata

**Cowrie** (3.1.11) is a medium-interaction SSH honeypot. It speaks real SSH, accepts a few weak passwords (for example `root` / `admin123`), and then gives the attacker a convincing fake Linux shell written in Python. Nothing the attacker types runs on a real system. When an attacker downloads a file with `wget` or `curl`, Cowrie really fetches it, records its SHA-256 and stores it, but never runs it. Every event goes to `cowrie.json` as one JSON object per line: `cowrie.login.failed`, `cowrie.login.success`, `cowrie.command.input`, `cowrie.session.file_download` and so on.

The fake host is called `srv-db01`, so it looks like a database server worth breaking into.

**Suricata** (8.0.8) is a network intrusion detection system. It watches the honeypot's traffic and writes `eve.json`. It runs the ET Open ruleset plus one custom signature, sid `9000001`: an HTTP request *from* the honeypot (`$HOME_NET`) to a bare IP address for a script or binary (`.sh`, `.pl`, `.py`, `.bin`, or botnet architecture names such as `x86`, `arm7`, `mipsel`). That's how most Linux botnet droppers fetch their payload, and it's the network view of the same event Cowrie logs as a download.

**Port split.** Cowrie listens on port 22, where every bot knocks. The real admin SSH is on port 22222: key-only, and the firewall accepts it only from the host and from Wazuh. So legitimate admins use 22222 from known addresses, and everyone else who knocks on 22 lands in the fake shell.

**Data split.** Logs live in `data/logs/` (readable by the log puller). Captured files and TTY recordings live in `data/evidence/`, owned by Cowrie and never pulled off the honeypot. Captured files are treated as live malware: looked up by hash, never executed, never committed.

## 4. The SIEM: Wazuh, and how logs get there

**Wazuh** 4.14.11 runs as the official single-node Docker deployment: manager (rules and alerts), indexer (OpenSearch storage) and dashboard. The indexer gets an ISM policy that deletes old indices, so the disk doesn't fill up.

**The pull model.** The honeypot is assumed compromised, so it must never hold credentials to anything. Instead, Wazuh *pulls* its logs:

- Every 5 minutes, a systemd timer on the Wazuh VM runs `siem/pull_logs.sh`.
- The script connects to the honeypot as `logpull`. That account's single authorized key is pinned to `restrict,command="rrsync -ro /opt/honeypot/data/logs"`, so even with the key you can only *read* that one folder.
- The honeypot's SSH host key is pinned on the Wazuh side, so there's no trust-on-first-use.
- The pull is offset-based and append-only: it tracks how far it has read in each file. A log rotation or the laptop being off for days loses nothing and duplicates nothing. `siem/test_pull.sh` proves that.

**The agent model.** The domain controller is a *trusted* machine on the internal network, so it runs a normal Wazuh agent that *pushes* events to the manager on TCP 1514. The difference between the two models is deliberate: trusted machines push, and assumed-hostile machines are pulled from.

**How a rule matches.** Wazuh first runs a *decoder* that turns the raw line into fields (`srcip`, `win.eventdata.targetUserName`…). Then events walk a tree of rules: a child rule is tried only if its parent matched, and the **first matching child wins**. Frequency rules (`frequency`, `timeframe`, `same_field`, `different_field`, `if_matched_sid`) count related events, as in "5 failed logins from the same `src_ip` within 600 seconds". This first-match behaviour caused two of the bugs in section 11.

## 5. The Windows domain and the decoys

`acd-dc01` is a Windows Server 2025 domain controller for `acd.lab`, built fully unattended.

**Active Directory in brief.** A domain is a central directory of users, computers and policies. The domain controller stores it and answers "who is this, and what may they do?". Every authenticated user can read most of the directory, which is why an attacker with any foothold can list every service account.

**Kerberos and Kerberoasting.** A domain login gets a ticket-granting ticket (event 4768). To use a service, the user asks the DC for a service ticket for that service's SPN (event **4769**). Part of the service ticket is encrypted with the service account's password hash, and **any** domain user can request one for **any** SPN. An attacker requests tickets, takes them offline and cracks the passwords with no lockouts and no further traffic. That's Kerberoasting (T1558.003). RC4 encryption (`0x17`) cracks fastest.

**Why the decoy works.** A busy DC logs normal 4769s constantly, so spotting the malicious ones among them is hard. `svc-sqlbackup` has a believable SPN (`MSSQLSvc/sql01.acd.lab:1433`) and description, but nothing real uses it. A 4769 for it has a legitimate base rate of zero, so rule 9 is a single condition at level 14.

**Auditing.** Windows logs nothing that isn't switched on:
- `auditpol` enables the subcategories the rules need: Logon/Logoff, Kerberos Service Ticket Operations, Kerberos Authentication Service, File System, Process Creation, Account Management and Audit Policy Change.
- The Security log is 512 MB.
- PowerShell script-block logging (4104) is on.
- File System auditing does nothing until an object has a **SACL**. Only the decoy file gets one ("audit successful Read by Everyone"), so event 4663 fires for that file and nothing else floods the log.

**Sysmon** adds what the Security log lacks: full command lines with parent process and hashes (event 1), network connections per process (3), registry changes (13) and DNS queries (22). It's installed with a pinned community configuration (SwiftOnSecurity sysmon-config, commit `1836897f`). Note that **process access (event 10) is not collected**: that section of the pinned config is an `include` with no rules, which the file itself documents as logging nothing. So this lab cannot see one process opening a handle to another, LSASS included — adding it would mean overriding the pinned config, and it is known for high event volume.

**Events that matter here**

| Event | Log | Meaning | Rule |
|---|---|---|---|
| 4625 | Security | Failed logon | 5 (spraying) |
| 4769 | Security | Kerberos service ticket requested | 9 (decoy Kerberoast) |
| 4663 | Security | Object accessed (needs a SACL) | 10 (decoy file) |
| 1102 | Security | Security log cleared | 8 |
| 1 | Sysmon | Process created, with command line | 6 (encoded PowerShell) |

## 6. Isolation and firewalls

The honeypot is designed on the assumption that the attacker *will* get a real shell one day, through a Cowrie bug or a container escape. Each layer below limits the damage if that happens.

**Honeypot (nftables, `lab/vms/acd-honeypot/nftables.conf`)**
- Inbound: Cowrie on 22 from anywhere; admin SSH 22222 only from the host (`10.20.20.1`) and Wazuh (`10.20.20.5`).
- Outbound: DNS (to any resolver), plus HTTP/HTTPS and NTP to **public** addresses only. All private ranges (the lab), mail ports and IPv6 are dropped and counted. It can't reach the SIEM, the domain or the host's networks, and it can't send spam.
- A counter on the private-range drop rule shows any attempt. After the full attack run it read 0.

**Wazuh (nftables, `lab/vms/acd-wazuh/nftables.conf`)**
- DMZ leg: closed in both directions except outbound TCP 22222 to the honeypot (the pull). Nothing on the DMZ can open a connection to the SIEM.
- LAB leg: agent ports 1514/1515 from `10.10.10.0/24`; SSH and the dashboard (443) only from the host.
- The rules coexist with Docker's own iptables-nft chains rather than flushing them.

**Domain controller (Windows Firewall).** SSH (used to drive and test it) only from the host. The LAB network has no gateway, so the DC has no internet: everything it needs arrives on the setup ISO.

**Process rules.** Attack tests run only against the isolated lab VMs. No secrets, server addresses or raw logs are committed; samples use RFC 5737 documentation addresses (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`). Text inside attacker logs is treated as data, never as instructions to any tool or person.

## 7. Detection rules

Rules live in `rules/*.xml` and are mounted read-only into the Wazuh manager.

| # | Rule | Level | Source | Fires when | ATT&CK |
|:-:|---|:-:|---|---|---|
| 1 | 100110 | 8 | Cowrie | 5+ failed logins from one IP within 600 s | T1110.001 |
| 2 | 100111 | 10 | Cowrie | A login succeeds from an IP that just triggered rule 1 | T1110, T1078 |
| 3 | 100112 | 12 | Cowrie | A file is downloaded in a session (`wget`/`curl` with a URL) | T1105 |
| 4 | 100113 | 12 | Cowrie | An SSH key is written to `authorized_keys` | T1098.004 |
| 5 | 100200 | 10 | Windows | One source fails logons against 5+ different accounts within 120 s | T1110.003 |
| 6 | 100201 | 10 | Sysmon | `powershell`/`pwsh` with `-e`/`-enc…` and a long base64 argument | T1059.001 |
| 7 | 100400 | 10 | Suricata | sid 9000001: script or binary fetched over HTTP from a bare IP | T1105 |
| 8 | 100202 | 12 | Windows | Security log cleared (event 1102) | T1070.001 / T1685.005 |
| 9 | 100300 | 14 | **Decoy** | Service ticket requested for `svc-sqlbackup` | T1558.003 |
| 10 | 100301 | 13 | **Decoy** | `\Shares\IT\admin-passwords.xlsx` read | T1083 |

Rule-by-rule notes, parents and known false positives are in [`rules/README.md`](rules/README.md). A few design points:

- **Rule 1 is a threshold**, so slow (1 try per hour) or distributed (1 try each from many IPs) guessing gets past it. That's a known limitation, not a bug.
- **Rule 6 defers to stock rule 92057** when PowerShell itself launches the encoded PowerShell. That rule already alerts at level 12 for the same technique, and a second rule would double the alert. 100201 covers every other parent (`cmd.exe`, Office, scheduled tasks), and a test pins that behaviour.
- **Rule 8 extends stock rule 63103** instead of being its sibling, because real 1102 events reach 63103 first (section 11).

## 8. MITRE ATT&CK mapping

ATT&CK is MITRE's knowledge base of real adversary behaviour. **Tactics** are the attacker's goal at each step (Credential Access); **techniques** and **sub-techniques** are the method (T1110 Brute Force, T1110.003 Password Spraying); **procedures** are what a specific actor did. Every rule carries a technique ID, so Wazuh groups alerts by tactic.

Coverage against ATT&CK v20.1 (Enterprise, 15 tactics):

| Tactic | Technique | Rule |
|---|---|---|
| Initial Access, Persistence, Privilege Escalation, Stealth | T1078 Valid Accounts | 2 |
| Execution | T1059.001 PowerShell | 6 |
| Persistence, Privilege Escalation | T1098.004 SSH Authorized Keys | 4 |
| Defense Impairment | T1685.005 Clear Windows Event Logs | 8 |
| Credential Access | T1110.001, T1110.003, T1558.003 | 1, 5, 9 |
| Discovery | T1083 File and Directory Discovery | 10 |
| Command and Control | T1105 Ingress Tool Transfer | 3, 7 |

Nine of the 15 tactics have at least one rule. Reconnaissance, Resource Development, Lateral Movement, Collection, Exfiltration and Impact have none.

**Version drift.** ATT&CK v19 (April 2026) split *Defense Evasion* into **Stealth** (TA0005) and **Defense Impairment** (TA0112). Clear Windows Event Logs moved from T1070.001 to **T1685.005**. Wazuh 4.14.11 ships an older ATT&CK database that only knows T1070.001, so rule 8 keeps the old ID (with a comment giving the new one), and the dashboard can still label it.

**Coverage is not detection.** A green cell means a rule exists, not that every procedure of that technique is caught. Each claim here is backed by a test sample, and the limits of each rule are listed above.

## 9. Building the lab

Every VM is built from code. Nothing is clicked together in a GUI.

**Requirements:** Linux host with VMware Workstation Pro (tested on 26H1), Docker, 16 GB RAM, about 150 GB disk, and kernel headers for VMware's modules.

```bash
bash lab/install.sh            # honeypot, Wazuh, attacker
bash lab/install.sh --with-dc  # plus the Windows DC (downloads the 6 GB evaluation ISO)
```

`install.sh` asks once where to store VMs (saved to `lab/local.env`, gitignored), runs `lab/host_setup.sh` with sudo if VMware or the lab networks are missing, then builds each VM. What the pieces do:

- **`lab/host_setup.sh`** installs the VMware bundle, builds its kernel modules, and adds the host-only networks vmnet2 (10.10.10.0/24) and vmnet3 (10.20.20.0/24) with DHCP off.
- **`lab/build_vm.sh <name>`** builds one Linux VM:
  1. Downloads the Ubuntu 24.04 cloud image and verifies it against Ubuntu's SHA256SUMS.
  2. Converts it to a growable VMDK.
  3. Renders `lab/vms/<name>/user-data.tpl` into a **cloud-init** seed ISO, with users, keys, firewall, config files and the Docker images preloaded.
  4. Writes the `.vmx` and starts the VM.

  On first boot, cloud-init configures everything. Network interfaces are matched by MAC and renamed (`nat0`, `dmz0`, `lab0`), so the configuration doesn't depend on driver naming.
- **`lab/windows/build_dc.sh`**:
  1. Builds a second ISO containing `autounattend.xml`, `setup.ps1`, Sysmon, its config and the Wazuh agent MSI. Every download is pinned by SHA-256.
  2. Boots Windows Setup from it, with no prompts.
  3. `setup.ps1` runs across reboots: static IP, OpenSSH, AD DS and the `acd.lab` forest, users and decoys, audit policy, Sysmon, the agent.
  4. Takes about 15 minutes.
- **Secrets** (SSH keys, console and domain passwords) are generated on first build into `lab/.secrets/`, which is gitignored.

Day-to-day use:

```bash
ssh -i lab/.secrets/acd_lab acd@10.20.20.66 'attack all'   # brute force, session with download + key implant, nmap
# Wazuh dashboard: https://10.10.10.5 ; credentials in /opt/acd/siem/.env on the Wazuh VM
bash lab/windows/test_dc.sh                                 # DC checks + live decoy detections
```

## 10. Testing and results

| Check | What it proves | Result |
|---|---|---|
| `python3 rules/test_rules.py` | Every rule fires on its bad samples and stays silent on normal ones, through the real `wazuh-logtest` (pinned 4.14.11 image). Includes real Windows events captured from DC01. | all cases pass |
| `honeypot/test_cowrie.sh` | Cowrie produces the expected events for 5 scripted scenarios; regenerates sanitised samples | pass |
| `honeypot/suricata/test_signature.sh` | sid 9000001 fires on a bare-IP script fetch, not on normal downloads | 1 / 0 / 0 |
| `siem/test_pull.sh` | The log pull loses and duplicates nothing across rotation | 29/29 lines, 0 duplicates |
| Real VMware run, honeypot side | `attack all` → Wazuh | alerts 100110, 100111, 100112, 100113, 100400 all raised; honeypot private-range drop counter 0 |
| Pull reconciliation | Events on the honeypot vs. events read by Wazuh | `cowrie.json` 58 = 58 = 58, 0 duplicates, 0 drops |
| `lab/windows/test_dc.sh` | 20 configuration checks, the agent is active, then a live run (decoy ticket, decoy file read, encoded PowerShell, log clear); reverts to a clean snapshot afterwards | 24/24; rules 100300, 100301, 100201, 100202 fire on real events |
| `lab/windows/spray_test.sh` | Six deliberately-failing SMB logons from the host against six DC accounts (password spraying) | rule 100200 fires on the 5th distinct account; real 4625 events captured into the sample suite |

All ten rules now fire on live events. The real 4625 spray events are saved (sanitised) as `samples/windows/rule5_spray_real.jsonl` and run as case `r5_spray_real`, where the manager's real behaviour shows: stock rule 60122 claims each individual failed logon, and on the fifth distinct account our 100200 fires on top.

## 11. What broke, and what it taught

Real systems broke things that tests had passed. These are the useful lessons.

1. **VMware refused to start the VMs** ("operation was canceled"). Headless mode cancels anything that needs a dialog; the real message was in `vmware.log` under `Msg_Post`: *No PCIe slot available for SCSI0*. The generated `.vmx` lacked the PCIe bridge block that every wizard-made VM has. The VM images had been tested in QEMU, which never reads a `.vmx`. **A test only proves what it exercises.**
2. **The same error after the fix.** The failed attempt had written slot numbers into the `.vmx`, pinning the disk controller to a bridge's slot. Deleting the `pciSlotNumber` lines fixed it. **Check what a failure left behind.**
3. **"VMs are down" was the probe's bug.** The VMs answered ping and their serial console showed a clean boot; the SSH check passed its options as one unsplit string under zsh. **Verify the monitoring path before believing an outage.**
4. **Suricata rule 7 could never have fired.** Cowrie's downloads leave via NAT, and Docker masquerades them, so Suricata saw a source address outside `HOME_NET`. Fixed by listing every address the honeypot sends from in `HOME_NET`, while the attacker stays outside it. **An IDS signature depends on its network variables as much as its pattern.**
5. **Decoy-file rule failed on real events.** The Wazuh agent sends Windows paths with doubled backslashes (`C:\\Shares\\IT\\…`); the regex expected single ones, and so did the hand-written sample. Fixed with `\\+`. **A test is only as good as its sample: capture real events.**
6. **Log-cleared rule failed on real events.** Real 1102 events carry `severityValue: INFORMATION`, so stock rule 63108 and then 63103 claim them before any sibling of ours is tried. Fixed by extending 63103. The synthetic sample lacked that field and was replaced with the real event.
7. **The decoy-file event never reached Wazuh.** The agent's default Security-channel query excludes 4663. **Detection can fail at collection, before any rule runs**: check audit policy, SACL, agent query, decoder and rule as one pipeline.
8. **A snapshot revert locked the agent out.** The snapshot held an old agent key, and the manager refused re-enrolment under the same name. Fixed by removing the stale agent and retaking the snapshot. Snapshot reverts also restore the old clock, so the test resyncs time before checking alerts.

## 12. Validation against public datasets

Passing your own tests is not the same as working on real data. The next step scores the rules against public corpora they were never tuned on. Each set is split into a tuning part and a held-out part that is scored once.

`rules/eval_dataset.py` does the scoring: it streams a foreign newline-JSON log through the *actual* rules in the same throwaway `wazuh-manager` container the test harness uses, counts what fires per rule, and (for Cowrie) counts raw ground-truth events straight from the data, so recall is a transparent `fires ÷ ground truth` rather than a guess. One logtest session is used for the whole corpus, in time order, so frequency rules (brute force, spraying) accumulate exactly as the live manager would see them.

| Rules | Dataset | Measures |
|---|---|---|
| 1–4 | CyberLab honeynet: 293 days of real Cowrie JSON, CC BY 4.0 ([Zenodo 3687527](https://zenodo.org/records/3687527)) | recall against an independent count, alerts per day, field drift between Cowrie versions |
| 5, 6, 8, 9 | [Splunk attack_data](https://github.com/splunk/attack_data) (tuning), [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (held out) | whether rules fire on attacks recorded on other machines |
| 7 | Mirai pcap from [malware-traffic-analysis.net](https://malware-traffic-analysis.net/2025/12/17/index.html); benign traffic from [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) Monday and [Stratosphere](https://www.stratosphereips.org/datasets-overview) normal captures | recall on a real dropper; false positives on normal traffic |

**Result (CyberLab, rules 1–4).** A 21-day representative sample (2019-05-13 → 2020-02-18, 11,289,755 events, 0 parse errors) scored at 2,738 events/s. Every successful honeypot login was alerted — **725,729 / 725,729 = 100% recall**. Note what that does and does not show: the rule and the ground-truth count key on the same event name, so 100% proves the pipeline lost and misread nothing. It is not a measure of detection cleverness.

The **frequency-based** figures from that run (the `100102`/`100111` split, and the brute-force alerts per day) are **artefacts of bulk replay** and have been withdrawn — Wazuh's timeframe is measured on processing time, and at 2,738 events/s a 600-second window spanned about three sampled days. Recounted against the events' own timestamps, **0.61%** of successful logins were preceded by 5+ failures from the same source within 600 s (4,412 / 725,729). Full method, numbers and honest caveats (anonymised-IP mapping, count-based frequency replay) are in [`rules/EVALUATION.md`](rules/EVALUATION.md); re-run the full 293 days with `rules/test_support/score_corpus.sh 1`.

The decoy rules (9, 10) can't be scored on anyone else's data, because no one else has our decoy names. Public sets check field parsing only, and the live DC test stays the proof. Only network captures are used from malware sites; samples are never downloaded or run.

## 13. Limitations and next steps

- **The spray that proved rule 5 came from the host, not a separate attacker box.** The events are real (NTLM network logons, logon type 3, a real remote source address), but a more realistic run would spray and Kerberoast from the attacker VM with `kerbrute` / impacket `GetUserSPNs`. That is on the Level 2 plan.
- **Live honeypot data is still self-generated, but the rules are now proven on real attacker traffic.** They scored 100% recall on successful-login detection across 11.3M events of the CyberLab honeynet corpus ([`rules/EVALUATION.md`](rules/EVALUATION.md)). A short internet-facing run of our own honeypot is still on the Level 2 plan.
- **Single DC, single domain.** Fine for a lab; a real estate has many DCs and much more noise.
- **Wazuh-only rules.** A Sigma version of each rule, converted to Splunk SPL and Microsoft Sentinel KQL, would make them portable.
- **Incident reports.** Five reports (alert → evidence → verdict → response) built from the lab's own alerts.
