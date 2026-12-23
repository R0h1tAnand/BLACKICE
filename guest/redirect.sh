#!/usr/bin/env bash
# Send the guest's DNS and HTTP to the unprivileged simulator ports. Run with sudo after a reboot.
# Remove with: sudo nft delete table inet blackice
set -euo pipefail
nft -f - <<'NFT'
table inet blackice
delete table inet blackice
table inet blackice {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "virbr-bice" udp dport 53 redirect to :5353
    iifname "virbr-bice" tcp dport 80 redirect to :8080
  }
}
NFT
