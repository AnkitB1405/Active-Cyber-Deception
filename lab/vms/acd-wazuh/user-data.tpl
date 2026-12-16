#cloud-config
# Rendered by lab/build_vm.sh
hostname: @@HOSTNAME@@
manage_etc_hosts: true
ssh_pwauth: false
disable_root: true

users:
  - name: acd
    groups: [sudo]
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: false
    passwd: '@@PWHASH@@'
    ssh_authorized_keys:
      - @@LAB_PUB@@
  - name: siempull                     # runs the log pull; cannot log in
    shell: /usr/sbin/nologin
    lock_passwd: true

package_update: true
packages: [docker.io, docker-compose-v2, rsync, nftables, open-vm-tools]

write_files:
  - path: /etc/ssh/sshd_config.d/10-acd.conf
    content: |
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      PermitRootLogin no
      AllowUsers acd
      MaxAuthTries 3
  - path: /etc/nftables.conf
    encoding: b64
    content: @@NFT_B64@@
  - path: /var/lib/acd/payload.tgz             # siem/ and rules/*.xml from the repo
    encoding: b64
    content: @@PAYLOAD_B64@@
  - path: /etc/sysctl.d/99-wazuh.conf          # the indexer (OpenSearch) refuses to start below this
    content: |
      vm.max_map_count=262144
  - path: /etc/systemd/system/docker.service.d/10-acd.conf   # containers bind to 10.10.10.5: wait for the NICs
    content: |
      [Unit]
      After=network-online.target
      Wants=network-online.target
  - path: /etc/systemd/system/honeypot-pull.service          # system version of siem/systemd/ (that one is a user unit)
    content: |
      [Unit]
      Description=Pull honeypot logs into the lab SIEM directory
      [Service]
      Type=oneshot
      User=siempull
      ExecStart=/opt/acd/siem/pull_logs.sh
  - path: /usr/local/sbin/acd-wazuh-init
    permissions: '0755'
    content: |
      #!/bin/bash
      # First boot: unpack, load preloaded images, generate certs/passwords, wire the pull, start the stack
      set -euo pipefail
      sysctl --system >/dev/null
      mkdir -p /opt/acd && tar -xzf /var/lib/acd/payload.tgz -C /opt/acd --no-same-owner
      if mount -o ro /dev/disk/by-label/cidata /mnt; then
        [ ! -f /mnt/images.tar ] || docker load -i /mnt/images.tar
        umount /mnt
      fi
      cd /opt/acd/siem
      ./setup.sh
      set_env() { sed -i "s|^$1=.*|$1=$2|" .env; }
      set_env AGENT_BIND_IP @@LAB_HOST@@
      set_env DASHBOARD_BIND_IP @@LAB_HOST@@
      set_env HONEYPOT_HOST @@HONEYPOT_IP@@
      set_env HONEYPOT_PORT @@HONEYPOT_PORT@@
      set_env HONEYPOT_USER logpull
      set_env HONEYPOT_KEY /opt/acd/siem/pull_key
      chgrp siempull .env; chmod 640 .env
      chown -R siempull:siempull data
      docker compose up -d
  - path: /opt/acd/siem/pull_key               # deferred: needs the user to exist; read-only pull key for logpull
    defer: true
    owner: siempull:siempull
    permissions: '0600'
    content: |
@@PULL_KEY_YAML@@
  - path: /home/siempull/.ssh/known_hosts      # the honeypot's pinned host key: no trust-on-first-use
    defer: true
    owner: siempull:siempull
    permissions: '0644'
    content: |
      @@KNOWN_HOSTS_LINE@@

runcmd:
  - [systemctl, restart, ssh]
  - [systemctl, enable, --now, nftables.service]
  - [/usr/local/sbin/acd-wazuh-init]
  - [sh, -c, 'cp /opt/acd/siem/systemd/honeypot-pull.timer /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now honeypot-pull.timer']
