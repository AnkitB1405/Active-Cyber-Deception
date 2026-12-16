# SIEM: Wazuh single node (Docker) + honeypot log pull

Wazuh 4.14.11, from github.com/wazuh/wazuh-docker tag v4.14.11 `single-node`. Differences from upstream are listed at the top of `docker-compose.yml`.

## Run
```
./setup.sh                 # .env with random passwords, TLS certs, indexer password hashes (certs/, gitignored)
docker compose up -d       # ~2 min until the manager has connected Filebeat to the indexer
./ism_policy.sh            # once: delete wazuh-alerts-* after 30 days
docker compose down -v     # tear down AND delete all data
```
Dashboard https://127.0.0.1 (user `admin`, password `INDEXER_PASSWORD` in `.env`). Indexer 127.0.0.1:9200, API 127.0.0.1:55000. Agent ports 1514/1515 bind to `AGENT_BIND_IP` (default 127.0.0.1; set to the VirtualBox host-only IP in Phase 3). Our rules in `../rules/` are mounted read-only into `/var/ossec/etc/rules/`; after editing one, `docker compose restart wazuh.manager` (and save in place: an editor that replaces the file leaves the container on the old inode).
Cert generation downloads `wazuh-certs-tool.sh` from packages.wazuh.com (version 4.14, not hash-pinned by upstream).

## Pull design (pull_logs.sh)
1. `rsync` copies the server's `cowrie.json*` and `eve.json*` into `data/mirror/` (a plain mirror that Wazuh never reads).
2. Per file we keep a byte offset in `data/state/`; only bytes after it, up to the last newline (a half-written line waits for the next run), are appended to `data/honeypot/cowrie/cowrie.json` and `.../suricata/eve.json`, the only files Wazuh tails.
3. Rotation: Cowrie renames `cowrie.json` to `cowrie.json.YYYY-MM-DD`. The first rotated file we have not seen inherits the live file's offset; later unseen rotated files start at 0, so a multi-day gap loses and repeats nothing.
4. Wazuh's localfile remembers its read position (and a hash of the file head) per file. Appends are read from that position. A truncated or replaced file (rsync does this by default: new temp file, rename) looks new or shrunk, so Wazuh re-reads it from byte 0 and every old event is alerted twice. Hence the append-only file that is never replaced.
5. Ceilings: the appended files grow forever (30-day index retention does not trim them; truncate them only together with Wazuh's state). A crash between append and offset save repeats at most one chunk. Suricata is handled like Cowrie assuming date-suffixed rotation; the honeypot has no logrotate for it yet. If a live file ever shrinks without a rotated copy, the script warns and skips it.

`./test_pull.sh` simulates this with two local directories (append, partial line, rotation, 3 rotations in one backlog) and compares the result byte for byte with what the "server" logged.

## Timer
```
mkdir -p ~/.config/systemd/user && cp systemd/honeypot-pull.* ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now honeypot-pull.timer
systemctl --user list-timers honeypot-pull; journalctl --user -u honeypot-pull -n 20
```
The timer only fires while you are logged in unless you run `loginctl enable-linger $USER`. Edit `ExecStart` if the repo is not under `~/Projects/`.

## Server side (documentation only; nothing here has been applied)
Create user `logpull` (no password, no sudo, not in the docker group) and put this single line in `/home/logpull/.ssh/authorized_keys`, with a dedicated lab key whose public half you paste in:
```
restrict,command="/usr/bin/rrsync -ro /opt/honeypot/data/logs" ssh-ed25519 AAAA...lab-pull-key logpull@lab
```
`rrsync -ro` confines the key to `data/logs/` (only `cowrie/` and `suricata/` logs), read-only, and `restrict` turns off forwarding, pty and agent. Captured malware, tty replays and Cowrie's host keys live in `data/evidence/`, outside that tree, so a stolen lab key can't read them. Downloads are investigated by the SHA-256 in the log, never copied to the lab. Pin the server host key in `~/.ssh/known_hosts` before the first timer run (`HONEYPOT_PORT` is the admin port). `rrsync` ships in the `rsync` package (Debian/Ubuntu: `/usr/bin/rrsync`).
