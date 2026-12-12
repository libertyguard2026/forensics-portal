#!/usr/bin/env bash
# Gives this server its own READ-ONLY key for downloading Liberty Guard app updates from GitHub (instead of a token in the address).
# Run with:  bash ~/forensics-portal/_server/deploykey.sh
set -e
mkdir -p ~/.ssh && chmod 700 ~/.ssh
K=~/.ssh/lg_app_deploy
[ -f "$K" ] || ssh-keygen -q -t ed25519 -N "" -C "vultr-server read-only (Liberty Guard app)" -f "$K"
# GitHub's published server key (checked against GitHub's official fingerprint before it is trusted)
if ! ssh-keygen -F github.com >/dev/null 2>&1; then
  T="$(mktemp)"; ssh-keyscan -t ed25519 github.com 2>/dev/null > "$T"
  if ssh-keygen -lf "$T" | grep -q "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"; then cat "$T" >> ~/.ssh/known_hosts; else echo "STOPPED: GitHub's key did not match its official fingerprint. Send a screenshot of this."; rm -f "$T"; exit 1; fi
  rm -f "$T"
fi
grep -q "Host github-lgapp" ~/.ssh/config 2>/dev/null || printf "\nHost github-lgapp\n  HostName github.com\n  User git\n  IdentityFile %s\n  IdentitiesOnly yes\n" "$K" >> ~/.ssh/config
chmod 600 ~/.ssh/config
cd ~/Liberty-guard- && git remote set-url origin git@github-lgapp:libertyguard2026/Liberty-guard-.git
echo; echo "Copy everything on the next line (it is the public half of the key, safe to share with GitHub):"; echo; cat "$K.pub"; echo
