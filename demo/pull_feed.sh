#!/usr/bin/env bash
# "Another machine in the company" pulling HydraPoT's threat feed and protecting itself.
# Dry run: prints the firewall rules it WOULD apply, never changes anything.
FEED=${1:-http://127.0.0.1:8099/blocklist.txt}
echo "pulling $FEED"
body=$(curl -fsS -m 10 "$FEED") || { echo "feed not reachable"; exit 1; }
n=$(echo "$body" | grep -vc '^#')
echo "$n indicators received"; echo
echo "$body" | grep -v '^#' | while read -r value rest; do
  case "$value" in
    http*) host=${value#*://}; host=${host%%/*}; echo "  DRY-RUN: proxy block  $value        # malware URL" ;;
    *)
      if [[ "$value" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then echo "  DRY-RUN: sudo ufw insert 1 deny from $value        # attacker IP"
      else echo "  DRY-RUN: edr hash-ban $value"; fi ;;
  esac
done
echo; echo "(dry run: nothing was changed on this machine)"
