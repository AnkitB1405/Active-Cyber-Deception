# Optional: running the honeypot on the internet (Azure)

The main lab runs locally (`lab/install.sh`). This guide is for a short internet-facing run to collect real attacker data. It costs money and exposes a server, so check your provider's terms first.

About 30 minutes of your time. Steps 1 and 4 need you, because they need your Azure login. Claude runs steps 2 and 3 over SSH.

**Before you start:** Azure for Students is active, and a budget alert is set (portal → Cost Management → Budgets → $20 and $50).

## 0. Keys (laptop, once)

```bash
ssh-keygen -t ed25519 -f ~/.ssh/acd_admin -C acd-admin            # set a passphrase
ssh-keygen -t ed25519 -f ~/.ssh/acd_pull  -C acd-pull -N ""       # no passphrase: the timer uses it
curl -4 ifconfig.me                                               # your public IP, for step 1
```

`acd_admin` can log in and administer the server. `acd_pull` can only read logs (it's locked to read-only `rsync` on `data/logs/`). Neither key is used anywhere else.

## 1. Create the server: you, in Azure Cloud Shell

Portal → Cloud Shell → Bash. Upload `honeypot/azure_create.sh` (Manage files → Upload). Fill in `MY_IP`, `ADMIN_PORT` and `ADMIN_PUB` at the top, then run `bash azure_create.sh`. Send Claude the **public IP** and **admin port**. They go into `siem/.env`, never into Git.

At this point only your IP can reach the server, on 22 and the admin port. Outbound traffic is limited to ports 80 and 443, and mail is blocked.

## 2. Prepare: Claude, over SSH on port 22

```bash
rsync -a --exclude data -e "ssh -i ~/.ssh/acd_admin" honeypot/ acdadmin@IP:/tmp/honeypot/
scp -i ~/.ssh/acd_admin ~/.ssh/acd_pull.pub acdadmin@IP:/tmp/honeypot/    # public half only
ssh -i ~/.ssh/acd_admin acdadmin@IP
  sudo mv /tmp/honeypot /opt/honeypot && cd /opt/honeypot
  sudo cp .env.example .env && sudo nano .env        # HOME_NET=[<ip -4 -br addr show eth0>/32]
  sudo ./server_setup.sh prepare ADMIN_PORT "$(cat acd_pull.pub)"
```

This installs Docker, creates the `logpull` user, puts admin SSH on **both** 22 and the admin port, and starts Cowrie on 2222 with Suricata.

## 3. Move admin SSH off 22: Claude

1. **Keep the step 2 session open.** In a new terminal: `ssh -i ~/.ssh/acd_admin -p ADMIN_PORT acdadmin@IP`.
2. Only if that works: `sudo ./server_setup.sh finalize ADMIN_PORT`. The real sshd leaves 22, Cowrie takes it, and the script checks that `logpull` can read the logs but not `evidence/`.
3. Reboot test: `sudo reboot`, wait a minute, and SSH back in on the admin port. `docker compose ps` should show cowrie and suricata running.
4. Test session from the laptop: `ssh root@IP` (password `admin123`), then run `wget http://1.1.1.1/test.sh` and `exit`. Confirm that `cowrie.json` shows the login and `eve.json` shows an alert with sid 9000001.

**Locked out?** No SSH is needed for this. In Cloud Shell:
`az vm run-command invoke -g acd-honeypot -n srv-db01 --command-id RunShellScript --scripts "rm /etc/ssh/sshd_config.d/10-acd.conf; systemctl daemon-reload; systemctl restart ssh.socket"`

## 4. Open the honeypot: you, in Cloud Shell

```bash
az network nsg rule create -g acd-honeypot --nsg-name acd-nsg -n honeypot-ssh --priority 100 \
  --direction Inbound --access Allow --protocol Tcp --source-address-prefixes Internet --destination-port-ranges 22
az network nsg rule update -g acd-honeypot --nsg-name acd-nsg -n admin-ssh --destination-port-ranges ADMIN_PORT
```

Port 22 (Cowrie) is now open to the internet. The admin port stays open to your IP only. **The 14-day clock starts now.** Claude records the UTC start time in `reports/collection-log.md`.

**Your home IP changed?** `az network nsg rule update -g acd-honeypot --nsg-name acd-nsg -n admin-ssh --source-address-prefixes NEW_IP/32`

## End (2027-02-08): you, in Cloud Shell

After the final log pull: `az group delete -n acd-honeypot --yes`. This deletes the VM, disk, IP and firewall, and billing stops.
