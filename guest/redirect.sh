#!/usr/bin/env bash
# Send the guest's DNS and HTTP to the unprivileged simulator ports. Run with sudo after a reboot.
# Remove with: sudo nft delete table inet blackice
# When ufw is active it also gets two rules, for the isolated bridge only. Those last until
# removed: sudo ufw status numbered, then sudo ufw delete <number>.
set -euo pipefail
nft -f - <<'NFT'
table inet blackice
delete table inet blackice
table inet blackice {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "virbr-bice" udp dport 53 redirect to :10053
    iifname "virbr-bice" tcp dport 80 redirect to :10080
  }
}
NFT

# ufw drops what it does not know, which would leave the guest without answers.
if command -v ufw >/dev/null && LC_ALL=C ufw status | grep -q '^Status: active'; then
  ufw allow in on virbr-bice to 10.66.0.1 port 10053 proto udp comment 'BLACKICE simulated DNS'
  ufw allow in on virbr-bice to 10.66.0.1 port 10080 proto tcp comment 'BLACKICE simulated HTTP'
fi
