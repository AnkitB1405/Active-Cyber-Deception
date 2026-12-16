#!/usr/bin/env bash
# Phase 1, step 1: create the honeypot server in Azure. Run it in Azure Cloud Shell (Bash):
# portal.azure.com -> Cloud Shell icon -> Bash. Cloud Shell is already logged in, so nothing
# is installed on the laptop and no Azure credential ever touches this repo.
#
# Fill in the three values below first. Everything lives in one resource group, so
# `az group delete -n acd-honeypot` removes all of it (and stops billing) at the end.
set -euo pipefail

MY_IP="x.x.x.x"            # your laptop's public IPv4: run `curl -4 ifconfig.me` on the laptop
ADMIN_PORT="0"             # admin SSH port: any unused number from 40000-60000
ADMIN_PUB="ssh-ed25519 AAAA... acd-admin"   # contents of ~/.ssh/acd_admin.pub

RG=acd-honeypot LOC=centralindia VM=srv-db01 NSG=acd-nsg
[[ $MY_IP != x.x.x.x && $ADMIN_PORT != 0 && $ADMIN_PUB != *AAAA...* ]] || { echo "fill in MY_IP, ADMIN_PORT, ADMIN_PUB"; exit 1; }

az group create -n $RG -l $LOC -o none
az network nsg create -g $RG -n $NSG -o none

rule() { az network nsg rule create -g $RG --nsg-name $NSG -o none "$@"; }
# INBOUND. Only you, on 22 (temporary, for setup) and the admin port. Port 22 opens to the
# internet only at the very end (step 4 in DEPLOY.md), once Cowrie owns it.
rule -n admin-ssh --priority 110 --direction Inbound --access Allow --protocol Tcp \
     --source-address-prefixes "$MY_IP/32" --destination-port-ranges 22 "$ADMIN_PORT"
# OUTBOUND. Web only (apt, Docker images, Suricata rules, Cowrie's emulated wget/curl).
# Mail is denied explicitly, everything else to the internet is denied by the last rule.
# Azure's own DNS and metadata (168.63.129.16, 169.254.169.254) are not filtered by NSGs.
rule -n deny-smtp     --priority 100  --direction Outbound --access Deny  --protocol Tcp \
     --destination-address-prefixes Internet --destination-port-ranges 25 465 587
rule -n allow-web     --priority 200  --direction Outbound --access Allow --protocol Tcp \
     --destination-address-prefixes Internet --destination-port-ranges 80 443
rule -n deny-internet --priority 4000 --direction Outbound --access Deny  --protocol '*' \
     --destination-address-prefixes Internet --destination-port-ranges '*'

# 2 vCPU / 4 GiB: Suricata with ET Open uses ~0.6 GiB, so 1-2 GiB sizes are too tight.
az vm create -g $RG -n $VM -o table \
  --image Ubuntu2404 --size Standard_B2als_v2 \
  --admin-username acdadmin --ssh-key-values "$ADMIN_PUB" \
  --nsg $NSG --public-ip-sku Standard \
  --os-disk-size-gb 30 --storage-sku StandardSSD_LRS

echo
echo "Public IP: $(az vm show -d -g $RG -n $VM --query publicIps -o tsv)  <- give this to Claude, never commit it"
az network nsg rule list -g $RG --nsg-name $NSG -o table
