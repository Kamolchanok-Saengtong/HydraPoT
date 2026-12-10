#!/usr/bin/env bash
# Stop the demo's SOC page, found by its port (never by name).
pid=$(ss -ltnp 2>/dev/null | grep ":8099 " | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)
[ -n "$pid" ] && kill -TERM "$pid" && echo "stopped SOC page :8099 (pid $pid)"
