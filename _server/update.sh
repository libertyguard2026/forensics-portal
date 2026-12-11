#!/usr/bin/env bash
# Pulls the latest verification server code and restarts it. Run with:  bash ~/forensics-portal/_server/update.sh
set -e; DIR="$(cd "$(dirname "$0")" && pwd)"; cd "$DIR/.." && git pull --ff-only
if [ -f "$DIR/.env" ] && ! grep -q "^GEMINI_API_KEY=" "$DIR/.env"; then
  GK="$(grep -E '^GEMINI_API_KEY=' "$HOME/Liberty-guard-/.env" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"'"'"'"')"
  printf "GEMINI_API_KEY=%s\nGEMINI_MODEL=gemini-3.5-flash\n" "$GK" >> "$DIR/.env"
fi
pm2 restart dfip-api >/dev/null && echo "DONE: updated and restarted."
