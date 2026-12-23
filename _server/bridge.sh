#!/usr/bin/env bash
# Connects the DFIP server to the Liberty Guard app on this same server (private evidence connection).
# Creates one shared secret, saves it in both .env files and restarts both. Run with:  bash ~/forensics-portal/_server/bridge.sh
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"; APPENV="$HOME/Liberty-guard-/.env"; DENV="$DIR/.env"
[ -f "$APPENV" ] || { echo "Liberty Guard app .env not found at $APPENV"; exit 1; }
KEY="$(openssl rand -hex 32)"
setv(){ if grep -q "^$2=" "$1"; then sed -i "s|^$2=.*|$2=$3|" "$1"; else echo "$2=$3" >> "$1"; fi; }
APORT="$(grep -E '^PORT=' "$APPENV" | tail -1 | cut -d= -f2 | tr -d '"'"'"' ')"; APORT="${APORT:-3000}"
DPORT="$(grep -E '^PORT=' "$DENV" 2>/dev/null | tail -1 | cut -d= -f2 | tr -d '"'"'"' ')"; DPORT="${DPORT:-4100}"
setv "$APPENV" DFIP_LINK_URL "http://127.0.0.1:$DPORT/internal/link"
setv "$APPENV" DFIP_BRIDGE_KEY "$KEY"; setv "$DENV" DFIP_BRIDGE_KEY "$KEY"; setv "$DENV" APP_BRIDGE_URL "http://127.0.0.1:$APORT/internal/dfip"
chmod 600 "$DENV"
cd "$HOME/Liberty-guard-"; if ! git pull --ff-only >/dev/null; then echo "STOPPED: the app update could not be downloaded from GitHub. Send a screenshot of this."; exit 1; fi; pm2 restart liberty-guard >/dev/null
cd "$DIR/.."; git pull --ff-only >/dev/null; pm2 restart dfip-api >/dev/null
echo "Waiting for the app to start…"; for i in $(seq 1 60); do
  C="$(curl -s -o /dev/null -w '%{http_code}' -H "x-dfip-bridge-key: $KEY" "http://127.0.0.1:$APORT/internal/dfip/index" || true)"
  [ "$C" = "200" ] && { echo "DONE: evidence connection works."; exit 0; }; sleep 3; done
echo "The app did not answer on port $APORT yet (last answer: $C). Send a screenshot of this."
