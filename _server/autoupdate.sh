#!/usr/bin/env bash
# Automatic updates for the DFIP server.
#   Install once:  bash ~/forensics-portal/_server/autoupdate.sh install
#   Turn off:      bash ~/forensics-portal/_server/autoupdate.sh remove
# Once installed, the server checks GitHub every 5 minutes and runs update.sh only when there is a new version.
# What happened is written to ~/dfip-autoupdate.log (kept short).
export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"
DIR="$(cd "$(dirname "$0")" && pwd)"; REPO="$DIR/.."; LOG="$HOME/dfip-autoupdate.log"; TAG="# dfip-autoupdate"

case "$1" in
  install)
    command -v crontab >/dev/null || { echo "Cron is not installed on this server."; exit 1; }
    LINE="*/5 * * * * bash $DIR/autoupdate.sh check $TAG"
    ( crontab -l 2>/dev/null | grep -v "$TAG"; echo "$LINE" ) | crontab -
    echo "DONE: automatic updates are on (checked every 5 minutes)."; exit 0 ;;
  remove)
    crontab -l 2>/dev/null | grep -v "$TAG" | crontab -
    echo "DONE: automatic updates are off."; exit 0 ;;
  check)
    cd "$REPO" || exit 1
    git fetch -q origin main 2>>"$LOG" || exit 0
    if [ "$(git rev-parse HEAD)" != "$(git rev-parse origin/main)" ]; then
      if git diff --name-only HEAD origin/main | grep -q '^_server/'; then
        { echo "$(date -u '+%Y-%m-%d %H:%M UTC') new version $(git rev-parse --short origin/main)"; bash "$DIR/update.sh"; } >>"$LOG" 2>&1
      else
        { echo "$(date -u '+%Y-%m-%d %H:%M UTC') website-only update $(git rev-parse --short origin/main), no restart needed"; git pull -q --ff-only; } >>"$LOG" 2>&1
      fi
      tail -n 200 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
    fi
    exit 0 ;;
  *) echo "Use: bash $0 install | remove"; exit 1 ;;
esac
