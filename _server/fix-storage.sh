#!/usr/bin/env bash
# Reads the real storage (MinIO) login from the running MinIO container and gives it to the verification server.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"; F="$DIR/.env"
CID="$(docker ps --format '{{.ID}} {{.Image}} {{.Names}}' | grep -i minio | head -1 | cut -d' ' -f1)"
if [ -z "$CID" ]; then echo "PROBLEM: no running MinIO container found."; exit 1; fi
ENVS="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$CID")"
U="$(printf '%s\n' "$ENVS" | grep -E '^MINIO_ROOT_USER=' | head -1 | cut -d= -f2-)"
P="$(printf '%s\n' "$ENVS" | grep -E '^MINIO_ROOT_PASSWORD=' | head -1 | cut -d= -f2-)"
if [ -z "$U" ] || [ -z "$P" ]; then echo "PROBLEM: could not read the MinIO login from the container."; exit 1; fi
setv(){ if grep -q "^$1=" "$F"; then sed -i "s|^$1=.*|$1=$(printf '%s' "$2" | sed -e 's/[|&\\]/\\&/g')|" "$F"; else printf '%s=%s\n' "$1" "$2" >> "$F"; fi; }
setv STORAGE_ACCESS_KEY "$U"; setv STORAGE_SECRET_KEY "$P"; chmod 600 "$F"
pm2 restart dfip-api >/dev/null; sleep 3
if curl -fsS http://127.0.0.1:4100/api/health >/dev/null; then
  pm2 save >/dev/null
  echo; echo "DONE: the verification server is running."
  echo
  echo "================ SAVE THESE TWO KEYS NOW ================"
  echo "Save both in your password manager. Do NOT send them in chat."
  echo "Admin key (to sign in at https://api.libertyguardapp.com/admin):"
  echo "   $(grep ^DFIP_ADMIN_KEY= "$F" | cut -d= -f2)"
  echo "Master encryption key (backup; without it stored documents can never be opened):"
  echo "   $(grep ^DFIP_MASTER_KEY= "$F" | cut -d= -f2)"
  echo "=========================================================="
else
  echo "PROBLEM: still not starting. Run:  pm2 logs dfip-api --lines 6 --nostream"; exit 1
fi
