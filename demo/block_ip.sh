#!/usr/bin/env bash
# Active defense step for the n8n playbook: deny an attacker address on the sensor's firewall.
# DRY-RUN by default: prints the exact command and records it in blocklist.log.
# Live mode (BLOCK_LIVE=1) really runs it, but never for loopback/private addresses.
ip="$1"
if ! [[ "$ip" =~ ^[0-9a-fA-F:.]{3,45}$ ]]; then echo "REFUSED: not an IP address"; exit 2; fi
cmd="sudo ufw insert 1 deny from $ip"
if [ "${BLOCK_LIVE:-0}" = 1 ]; then
  case "$ip" in 127.*|10.*|192.168.*|172.1[6-9].*|172.2?.*|172.3[0-1].*|::1) echo "REFUSED: $ip is a local address"; exit 3;; esac
  $cmd && echo "BLOCKED: $ip"
else
  echo "DRY-RUN: $cmd"
fi
echo "$(date '+%F %T') $cmd" >> "$(dirname "$0")/blocklist.log"
