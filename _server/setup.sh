#!/usr/bin/env bash
# Liberty Guard DFIP verification server — one-time setup on the Vultr server.
# Run with:  bash ~/forensics-portal/_server/setup.sh
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
APPENV="$HOME/Liberty-guard-/.env"
echo "== 1/5 Checking storage keys"
getv(){ grep -E "^$1=" "$APPENV" 2>/dev/null | head -1 | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//"; }
AK="$(getv STORAGE_ACCESS_KEY)"; SK="$(getv STORAGE_SECRET_KEY)"; GK="$(getv GEMINI_API_KEY)"
if [ -z "$AK" ] || [ -z "$SK" ]; then echo "Could not find STORAGE_ACCESS_KEY / STORAGE_SECRET_KEY in $APPENV"; exit 1; fi
echo "== 2/5 Creating secret keys"
NEWKEYS=0
if [ ! -f "$DIR/.env" ]; then
  MK="$(openssl rand -hex 32)"; AD="$(openssl rand -hex 24)"
  umask 077
  cat > "$DIR/.env" <<ENV
PORT=4100
PUBLIC_URL=https://api.libertyguardapp.com
PORTAL_ORIGIN=https://forensics.libertyguardapp.com
STORAGE_ENDPOINT_URL=http://127.0.0.1:9000
STORAGE_ACCESS_KEY=$AK
STORAGE_SECRET_KEY=$SK
DFIP_BUCKET=dfip-verification
DFIP_MASTER_KEY=$MK
DFIP_ADMIN_KEY=$AD
DIDIT_API_KEY=
DIDIT_WORKFLOW_ID=
DIDIT_WEBHOOK_SECRET=
GEMINI_API_KEY=$GK
GEMINI_MODEL=gemini-3.5-flash
ENV
  chmod 600 "$DIR/.env"; NEWKEYS=1
else echo "   (keys already exist, keeping them)"
  grep -q "^GEMINI_API_KEY=" "$DIR/.env" || printf "GEMINI_API_KEY=%s\nGEMINI_MODEL=gemini-3.5-flash\n" "$GK" >> "$DIR/.env"
fi
echo "== 3/5 Installing Caddy for the secure https connection"
if ! command -v caddy >/dev/null 2>&1; then
  apt-get update -y >/dev/null
  apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl gnupg >/dev/null
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
  chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg /etc/apt/sources.list.d/caddy-stable.list
  apt-get update -y >/dev/null && apt-get install -y caddy >/dev/null
fi
cat > /etc/caddy/Caddyfile <<'CADDY'
api.libertyguardapp.com {
  request_body {
    max_size 50MB
  }
  header {
    Strict-Transport-Security "max-age=31536000; includeSubDomains"
    -Server
  }
  reverse_proxy 127.0.0.1:4100
}
CADDY
systemctl enable caddy >/dev/null 2>&1 || true
systemctl restart caddy
echo "== 4/5 Opening the secure web ports"
if command -v ufw >/dev/null 2>&1; then ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null; fi
echo "== 5/5 Starting the verification server"
cd "$DIR"
if pm2 describe dfip-api >/dev/null 2>&1; then pm2 restart dfip-api >/dev/null; else pm2 start server.js --name dfip-api >/dev/null; fi
pm2 save >/dev/null
sleep 3
if curl -fsS http://127.0.0.1:4100/api/health >/dev/null; then echo; echo "DONE: the verification server is running."; else echo; echo "PROBLEM: the server did not start. Run:  pm2 logs dfip-api --lines 20"; exit 1; fi
if [ "$NEWKEYS" = "1" ]; then
  echo
  echo "================ SAVE THESE TWO KEYS NOW ================"
  echo "Save both in your password manager. Do NOT send them in chat."
  echo "Admin key (to sign in at https://api.libertyguardapp.com/admin):"
  echo "   $(grep ^DFIP_ADMIN_KEY= "$DIR/.env" | cut -d= -f2)"
  echo "Master encryption key (backup; without it stored documents can never be opened):"
  echo "   $(grep ^DFIP_MASTER_KEY= "$DIR/.env" | cut -d= -f2)"
  echo "=========================================================="
fi
