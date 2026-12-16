# Custom Wazuh rules

Stock ruleset surveyed in `wazuh/wazuh-manager:4.14.11`: 4625 = 60105/60122 (multi-failure 60204/60205, per IP only, no account count); 4769 = 60106 (success), 60131 (failure), plus level-0 92651; 4663 = none (only generic 60103); 1102 = 60117 (level 9, needs severity INFORMATION); Sysmon 1 encoded PowerShell = 92057 and similar, all need a PowerShell parent process or WMI; Suricata = 0475-suricata_rules.xml (86600 base, 86601 alerts, 86602 http); Cowrie = none.

| # | rule id | level | ATT&CK | new or extension | what it detects | known false positives | test cases |
|---|---|---|---|---|---|---|---|
| 5 | 100200 | 10 | T1110.003 | extension of 60122 | One source IP with 4625 failures against 5+ different accounts in 120 s | Shared NAT/jump host where several users fail at once; vulnerability scanners you run | r5_spray_bad, r5_spray_normal |
| 6 | 100201 | 10 | T1059.001 | new (sysmon_event1 group; stock 92057 needs a PowerShell parent) | powershell.exe/pwsh.exe with -e/-ec/-en.../-EncodedCommand and a 40+ char base64 argument | Admin tools and software deployment (SCCM, some installers) that pass encoded commands | r6_encps_bad, r6_encps_normal |
| 8 | 100202 | 12 | T1070.001 (T1685.005 since ATT&CK v19) | new (sibling of stock 60117, which is T1070.004 and level 9) | Event 1102, Security log cleared | Planned log maintenance by an admin | r8_logclear_bad, r8_logclear_normal |
| 9 | 100300 | 14 | T1558.003 | extension of 60106 / 60131 (also hung under 92651, see comment) | 4769 with ServiceName `svc-sqlbackup` (decoy). Description shows ticket encryption type; 0x17 = RC4 | Vulnerability scans or AD inventory tools enumerating all SPNs; nobody legitimate should request it | r9_kerberoast_bad, r9_kerberoast_normal |
| 10 | 100301 | 13 | T1083 | new (stock has no 4663 rule; child of 60103) | 4663 on an object ending `\Shares\IT\admin-passwords.xlsx` | Backup or AV agents that read every file, indexers; exclude by account if seen. T1005 (Data from Local System) fits if the file is copied rather than browsed | r10_decoyfile_bad, r10_decoyfile_normal |
| 1 | 100110 | 8 | T1110.001 | new (base 100100 and 100101 are ours; no stock Cowrie rules) | 5+ cowrie.login.failed from one src_ip in 600 s | Fires on virtually every internet bot BY DESIGN: the main tuning candidate (raise threshold or alert only when rule 2 follows) | cowrie_bruteforce, cowrie_few_failures |
| 2 | 100111 | 10 | T1110, T1078 | new (child of 100102, correlated with 100110) | Login success from an src_ip that tripped 100110 in the last 600 s | Depends on userdb.txt: only credentials listed there succeed, so a success after brute force means the list was guessed. Changing userdb.txt changes how often this fires | cowrie_bruteforce_success, cowrie_normal_login |
| 3 | 100112 | 12 | T1105 | new | cowrie.session.file_download with a url (wget/curl) | Bots fetching their own tooling is the normal case on a honeypot; every hit is real but expected. Plain file writes (no url) are excluded | cowrie_download |
| 4 | 100113 | 12 | T1098.004 | new | file_download/write whose destfile ends `.ssh/authorized_keys` (key written) | Low. Only writes are logged, `cat authorized_keys` is not. Listed before rule 3, so a key fetched by URL reports as 4 only | cowrie_ssh_key |
| 7 | 100400 | 10 | T1105 | extension of 86601 (stock Suricata alert) | Our Suricata signature 9000001: script/binary fetched over HTTP from a bare IP | Admins pulling installers from IP-addressed hosts; fires on the honeypot's own wget tests | r7_suricata_bad, r7_suricata_good |

## Samples

`samples/cowrie/` and `samples/suricata/` are real tool output from scripted attacks (Cowrie 3.1.11; eve.json lines), with addresses replaced by RFC 5737 documentation ranges. `samples/windows/*_real.jsonl` are real events captured from the lab DC (DC01, domain ACD) through the Wazuh agent, with SIDs sanitised; they are the authority. The other `samples/windows/` files are synthetic (hand-built in the `{"win":{"system":..,"eventdata":..}}` shape) and remain as extra positive and negative cases. Two rules were fixed after the real events disagreed with the synthetic ones: see DOCUMENTATION.md, section 11.

## Running the tests

1. Needs docker and the image `wazuh/wazuh-manager:4.14.11` (offline: the container uses `--network none`).
2. `python3 rules/test_rules.py` starts a throwaway manager with `rules/*.xml` mounted, sends each case through the logtest socket, prints a table, exits non-zero on any FAIL, removes the container.
3. Add a case: put events (one JSON per line) in `samples/`, add an object to `samples/cases.json` with `name`, `samples`, `log_format`, `location`, and `expect` (rule id that must fire) or `expect_silent` (list of ids that must not). A case's lines share one logtest session, so frequency rules accumulate.
4. New rule files: drop any `*.xml` into `rules/`; it is mounted automatically.
5. Windows only: logtest skips Wazuh's built-in Windows decoder, so `rules/test_support/` holds a test-only decoder named `windows_eventchannel` that lets the stock Windows rules run. It is never deployed.
