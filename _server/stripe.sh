#!/usr/bin/env bash
# Adds the Stripe secret key for the attorney $115 verification fee. Run with:  bash ~/forensics-portal/_server/stripe.sh
# The key is typed here on the server only. Never send it in chat or email.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"; F="$DIR/.env"
read -r -s -p "Stripe secret key (starts with sk_live_ or sk_test_): " K; echo
case "$K" in sk_live_*|sk_test_*) ;; *) echo "That doesn't look like a Stripe secret key. Nothing was saved."; exit 1;; esac
setv(){ if grep -q "^$1=" "$F"; then sed -i "s|^$1=.*|$1=$2|" "$F"; else echo "$1=$2" >> "$F"; fi; }
setv STRIPE_SECRET_KEY "$K"
pm2 restart dfip-api >/dev/null && echo "DONE: Stripe key saved and the server restarted."
