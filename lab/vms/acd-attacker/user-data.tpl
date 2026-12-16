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

package_update: true
packages: [nmap, hydra, sshpass, curl, netcat-openbsd, open-vm-tools]

write_files:
  - path: /etc/ssh/sshd_config.d/10-acd.conf
    content: |
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      PermitRootLogin no
      AllowUsers acd
  - path: /var/lib/acd/payload.tgz           # lab/attacks/
    encoding: b64
    content: @@PAYLOAD_B64@@

runcmd:
  - [systemctl, restart, ssh]
  - [sh, -c, 'mkdir -p /opt/acd && tar -xzf /var/lib/acd/payload.tgz -C /opt/acd && ln -sf /opt/acd/attacks/attack.sh /usr/local/bin/attack']
