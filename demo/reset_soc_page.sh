#!/usr/bin/env bash
# Empty the SOC page before a take.
curl -s -X POST http://127.0.0.1:8099/reset -d '{}' && echo " cleared"
