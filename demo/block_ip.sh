#!/usr/bin/env bash
# Active defense step for the n8n playbook: build the firewall rules for one attack.
#   block_ip.sh <attacker-ip> [--c2 IP...] [--ports PORT...]
#   deny the attacker coming in, deny the machines it pulls tools from (C2), deny the
#   ports its reverse shell and miner use going out.
# DRY-RUN by default: prints the exact commands and records them in blocklist.log.
# Live mode (BLOCK_LIVE=1) really runs them, but never for loopback/private/link-local addresses.
ip="$1"; shift
ipre='^[0-9]{1,3}(\.[0-9]{1,3}){3}$|^[0-9a-fA-F:]{3,45}$'
if ! [[ "$ip" =~ ^[0-9a-fA-F:.]{3,45}$ ]]; then echo "REFUSED: not an IP address"; exit 2; fi
local_ip() { case "$1" in 127.*|10.*|192.168.*|172.1[6-9].*|172.2?.*|172.3[0-1].*|169.254.*|0.*|::1|fe80:*) return 0;; esac; return 1; }
c2=(); ports=(); mode=""
for a in "$@"; do
  case "$a" in --c2) mode=c2;; --ports) mode=ports;;
    *) if [ "$mode" = c2 ] && [[ "$a" =~ $ipre ]] && [ "$a" != "$ip" ] && [[ " ${c2[*]} " != *" $a "* ]]; then c2+=("$a")
       elif [ "$mode" = ports ] && [[ "$a" =~ ^[0-9]{2,5}$ ]] && [ "$a" -le 65535 ] && [[ " ${ports[*]} " != *" $a "* ]]; then
         # never block the ports a normal machine needs: web, DNS, SSH, NTP, mail
         case "$a" in 22|25|53|80|123|443|587|993) ;; *) ports+=("$a");; esac
       fi;;
  esac
done
rules=("sudo ufw insert 1 deny from $ip comment 'HydraPoT: attacker'")
for c in "${c2[@]}"; do local_ip "$c" || rules+=("sudo ufw insert 1 deny out to $c comment 'HydraPoT: C2 server'"); done
for p in "${ports[@]}"; do rules+=("sudo ufw insert 1 deny out proto tcp to any port $p comment 'HydraPoT: reverse shell / miner port'"); done
for r in "${rules[@]}"; do
  if [ "${BLOCK_LIVE:-0}" = 1 ]; then
    if local_ip "$ip" && [[ "$r" == *"deny from"* ]]; then echo "REFUSED: $ip is a local address"; continue; fi
    eval "$r" && echo "APPLIED: $r"
  else
    echo "DRY-RUN: $r"
  fi
  echo "$(date '+%F %T') $r" >> "$(dirname "$0")/blocklist.log"
done
