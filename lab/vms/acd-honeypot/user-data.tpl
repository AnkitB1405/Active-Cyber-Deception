#cloud-config
# Rendered by lab/build_vm.sh: placeholders between double at-signs are filled from vm.env and lab/.secrets
hostname: @@HOSTNAME@@
manage_etc_hosts: true
ssh_pwauth: false
disable_root: true

# Fixed host key so Wazuh can pin it (built by build_vm.sh)
ssh_keys:
  ed25519_private: |
@@HOSTKEY_PRIV_YAML@@
  ed25519_public: @@HOSTKEY_PUB@@

users:
  - name: acd                          # admin: lab key over SSH, console password on the VM screen
    groups: [sudo]
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL       # key-only sshd, DMZ-only; needed for unattended tests
    lock_passwd: false
    passwd: '@@PWHASH@@'
    ssh_authorized_keys:
      - @@LAB_PUB@@
  - name: logpull                      # Wazuh's read-only log puller; no password
    shell: /bin/sh
    lock_passwd: true

# No package_upgrade: keeps first boot short and the download small
package_update: true
packages: [docker.io, docker-compose-v2, rsync, nftables, open-vm-tools]

write_files:
  - path: /etc/ssh/sshd_config.d/10-acd.conf     # sorts before cloud-init's 50-*: first value wins
    content: |
      Port @@ADMIN_PORT@@
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      PermitRootLogin no
      AllowUsers acd logpull
      X11Forwarding no
      MaxAuthTries 3
  - path: /etc/nftables.conf
    encoding: b64
    content: @@NFT_B64@@
  - path: /var/lib/acd/honeypot.tgz              # honeypot/ from the repo: compose, cowrie/, suricata/rules
    encoding: b64
    content: @@PAYLOAD_B64@@
  - path: /opt/honeypot/.env
    content: |
      COWRIE_PORT=22
      SURICATA_IFACE=nat0
      SURICATA_EXTRA_ARGS=-i dmz0
      # HOME_NET = the honeypot's own addresses: DMZ, VMware NAT (Cowrie's downloads leave masqueraded), Docker. Attacker .66 stays EXTERNAL
      HOME_NET=[@@DMZ_HOST@@/32,192.168.0.0/16,172.16.0.0/12]
  - path: /etc/systemd/system/acd-honeypot.service
    content: |
      [Unit]
      Description=ACD honeypot stack (Cowrie + Suricata)
      After=docker.service nftables.service ssh.service network-online.target
      Wants=network-online.target
      Requires=docker.service
      [Service]
      Type=oneshot
      RemainAfterExit=yes
      WorkingDirectory=/opt/honeypot
      ExecStart=/usr/bin/docker compose up -d
      ExecStop=/usr/bin/docker compose down
      TimeoutStartSec=900
      [Install]
      WantedBy=multi-user.target
  - path: /home/logpull/.ssh/authorized_keys      # deferred: runs after the user exists
    defer: true
    owner: logpull:logpull
    permissions: '0600'
    content: |
      restrict,command="/usr/bin/rrsync -ro /opt/honeypot/data/logs" @@PULL_PUB@@

runcmd:
  # Ubuntu 24.04 starts sshd from ssh.socket, which owns the listening port. daemon-reload re-runs
  # its generator so it picks up Port from the drop-in; then both units restart. Must precede
  # Cowrie, which takes port 22.
  - [sh, -c, 'mkdir -p /run/sshd && sshd -t && systemctl daemon-reload && systemctl restart ssh.socket ssh.service']
  - [tar, -xzf, /var/lib/acd/honeypot.tgz, -C, /opt/honeypot]
  # Same owners/modes as honeypot/server_setup.sh: logs/ readable by logpull, evidence/ Cowrie-only
  - [install, -d, -m, '755', /opt/honeypot/data, /opt/honeypot/data/logs, /opt/honeypot/data/logs/suricata, /opt/honeypot/data/suricata-lib]
  - [install, -d, -m, '755', -o, '999', -g, '999', /opt/honeypot/data/logs/cowrie]
  - [install, -d, -m, '700', -o, '999', -g, '999', /opt/honeypot/data/evidence, /opt/honeypot/data/evidence/cowrie, /opt/honeypot/data/evidence/cowrie/downloads, /opt/honeypot/data/evidence/cowrie/tty]
  # Preloaded images ride on the seed ISO (see build_vm.sh); without them compose just pulls
  - [sh, -c, 'mount -o ro /dev/disk/by-label/cidata /mnt && { [ ! -f /mnt/images.tar ] || docker load -i /mnt/images.tar; }; umount /mnt || true']
  - [systemctl, enable, --now, nftables.service]
  - [systemctl, enable, --now, acd-honeypot.service]
