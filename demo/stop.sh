#!/usr/bin/env bash
# Stop only what start.sh started, found by listening port (never by name).
for port in 8099 5678 2223; do
  pid=$(ss -ltnp 2>/dev/null | grep ":$port " | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)
  [ -n "$pid" ] && kill -TERM "$pid" && echo "stopped :$port (pid $pid)"
done
