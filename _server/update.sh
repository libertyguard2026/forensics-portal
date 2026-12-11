#!/usr/bin/env bash
# Pulls the latest verification server code and restarts it. Run with:  bash ~/forensics-portal/_server/update.sh
set -e; cd "$(dirname "$0")/.." && git pull --ff-only && pm2 restart dfip-api && echo "DONE: updated and restarted."
