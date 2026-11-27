#!/bin/sh
# Start the ARC Blast Shield CSV Analyst (stdlib only, no install needed).
# Usage: ./run.sh [--port 8080]
set -e
cd "$(dirname "$0")"
[ -f .env ] || cp .env.example .env
exec python3 run.py "$@"
