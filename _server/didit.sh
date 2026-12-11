#!/usr/bin/env bash
# Adds the Didit keys to the verification server. Run with:  bash ~/forensics-portal/_server/didit.sh
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"; F="$DIR/.env"
read -r -p "Didit API key: " K; read -r -p "Didit workflow ID: " W; read -r -p "Didit webhook secret: " S
setv(){ if grep -q "^$1=" "$F"; then sed -i "s|^$1=.*|$1=$2|" "$F"; else echo "$1=$2" >> "$F"; fi; }
setv DIDIT_API_KEY "$K"; setv DIDIT_WORKFLOW_ID "$W"; setv DIDIT_WEBHOOK_SECRET "$S"
pm2 restart dfip-api >/dev/null && echo "DONE: Didit keys saved and the server restarted."
