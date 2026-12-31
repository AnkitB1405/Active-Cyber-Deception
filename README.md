# Active Cyber Deception

**A SOC lab built around deception.** An SSH honeypot, a decoy Kerberos account and a decoy password file are planted where no legitimate user has a reason to touch them. A Wazuh SIEM collects everything and raises alerts mapped to MITRE ATT&CK. Every VM is built from code, and every rule is proven by tests and by attacks run in the lab.

`Wazuh 4.14.11` · `Cowrie 3.1.11` · `Suricata 8.0.8` · `Windows Server 2025 AD` · `Sysmon` · `MITRE ATT&CK` · `VMware` · `cloud-init` · `nftables`

> **Status:** lab built and proven in VMware. All ten rules fire on real events from attacks run in the lab, and the honeypot rules score **100% recall on successful-login detection across 11.3M events** of a real public honeynet corpus ([evaluation](rules/EVALUATION.md)). Next: incident reports, then portable Sigma/SPL/KQL versions.

Full write-up, covering how each part works, why it was built this way, test results and lessons learned: **[DOCUMENTATION.md](DOCUMENTATION.md)**.

---

## Architecture

```
          DMZ 10.20.20.0/24                                LAB 10.10.10.0/24
 +--------------+      +--------------------+  pull  +---------------------+
 | attacker     | ---> | honeypot           | <----- | Wazuh SIEM          |
 | attack all   |  :22 |  Cowrie (fake SSH) | rsync  |  manager, indexer,  |
 +--------------+      |  Suricata (IDS)    |  -ro   |  dashboard          |
                       |  web-only egress   |        +---------------------+
                       +--------------------+                  ^ agent
                                                    +---------------------+
                                                    | DC01  acd.lab       |
                                                    |  Sysmon, auditing   |
                                                    |  decoy SPN account  |
                                                    |  decoy file (SACL)  |
                                                    +---------------------+
```

The honeypot is assumed compromised. It holds no credentials, can't open connections to the lab, and its logs are *pulled* by Wazuh over a key that can only read one folder. The domain controller is trusted and pushes events through a normal agent.

## Detections

| # | Sensor | Detects | ATT&CK | Rule | Live |
|:-:|---|---|---|---|:-:|
| 1 | Cowrie | 5+ failed logins from one address in 10 min | T1110.001 | 100110 | ✔ |
| 2 | Cowrie | Successful login after a brute force | T1110, T1078 | 100111 | ✔ |
| 3 | Cowrie | File downloaded during a session | T1105 | 100112 | ✔ |
| 4 | Cowrie | SSH key written to `authorized_keys` | T1098.004 | 100113 | ✔ |
| 5 | Windows | One source failing against 5+ accounts | T1110.003 | 100200 | ✔ |
| 6 | Windows (Sysmon) | Encoded PowerShell command | T1059.001 | 100201 | ✔ |
| 7 | Suricata | Script/binary fetched over HTTP from a bare IP | T1105 | 100400 + sid 9000001 | ✔ |
| 8 | Windows | Security log cleared | T1070.001 (now T1685.005) | 100202 | ✔ |
| 9 | **Decoy** | Service ticket requested for the decoy account | T1558.003 | 100300 | ✔ |
| 10 | **Decoy** | Decoy file opened | T1083 | 100301 | ✔ |

`python3 rules/test_rules.py` runs every case through the real `wazuh-logtest`: bad samples must fire, normal samples must stay silent. The samples include real Windows events captured from the lab DC; two rules were fixed because those real events didn't match the synthetic ones. Rule details and false positives are in [`rules/README.md`](rules/README.md).

## Build it yourself

Requirements: a Linux host with VMware Workstation Pro, Docker, 16 GB RAM and about 150 GB of disk.

```bash
git clone https://github.com/AnkitB1405/Active-Cyber-Deception.git && cd Active-Cyber-Deception
bash lab/install.sh            # honeypot, Wazuh and attacker VMs
bash lab/install.sh --with-dc  # plus the Windows domain controller (6 GB evaluation ISO)

ssh -i lab/.secrets/acd_lab acd@10.20.20.66 'attack all'   # run the attack scenarios
bash lab/windows/test_dc.sh                                 # DC checks and live decoy detections
```

The Wazuh dashboard is at `https://10.10.10.5`. Keys and passwords are generated on first build into `lab/.secrets/`, which is never committed.

## Repository

```
lab/        VM builds as code: installer, host setup, cloud-init templates, firewalls, Windows DC, attacks
honeypot/   Cowrie + Suricata compose file, custom signature, tests, optional internet deployment
siem/       Wazuh single-node deployment, log pull and its test
rules/      custom Wazuh rules and the test runner
samples/    sanitised log samples (RFC 5737 documentation addresses) used by the tests
```

## Credits

Code by Ankit Bembalgi ([@AnkitB1405](https://github.com/AnkitB1405)). Documentation written with Claude. Started as a team project; completed individually.
