#!/usr/bin/env bash
# Fix after the server upgrade: Docker's port forwarding no longer works on the new system version, so MinIO is unreachable.
# This recreates the MinIO container on the server's own network (no Docker port forwarding needed).
# Same image, same stored files, same passwords (copied without being shown). If anything fails, the old container is put back.
# The storage address stays as before (port 9000); the MinIO admin console becomes reachable only from the server itself.
# Run with:  bash ~/forensics-portal/_server/minio-hostnet.sh
set -u
docker inspect minio >/dev/null 2>&1 || { echo "STOPPED: no container named minio."; exit 1; }
IMG="$(docker inspect minio --format '{{.Config.Image}}')"
ENVF="$(mktemp)"; chmod 600 "$ENVF"
docker inspect minio --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -v '^PATH=' | sed '/^$/d' > "$ENVF"
MOUNTS="$(docker inspect minio --format '{{range .Mounts}}{{if eq .Type "bind"}}-v {{.Source}}:{{.Destination}} {{else}}-v {{.Name}}:{{.Destination}} {{end}}{{end}}')"
[ -n "$MOUNTS" ] || { echo "STOPPED: could not find where MinIO keeps its files. Nothing was changed."; rm -f "$ENVF"; exit 1; }
echo "Stopping the old MinIO container (kept as a fallback)…"
docker stop minio >/dev/null && docker rename minio minio-old
docker update --restart no minio-old >/dev/null
# shellcheck disable=SC2086
docker run -d --name minio --network host --restart unless-stopped --env-file "$ENVF" $MOUNTS "$IMG" server /data --address ":9000" --console-address "127.0.0.1:9001" >/dev/null
rm -f "$ENVF"
for i in $(seq 1 20); do
  C="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9000/minio/health/live)"; [ "$C" = "200" ] && break; sleep 2
done
if [ "$C" = "200" ]; then
  docker rm minio-old >/dev/null
  pm2 restart dfip-api >/dev/null 2>&1 || (cd "$(dirname "$0")" && pm2 start server.js --name dfip-api >/dev/null); pm2 save >/dev/null
  sleep 5; H="$(curl -s https://api.libertyguardapp.com/api/health)"
  echo "MinIO answers: 200"; echo "DFIP health: $H"; echo "DONE: MinIO and the DFIP are back."
else
  echo "MinIO did not start (answer $C). Putting the old container back…"
  docker rm -f minio >/dev/null 2>&1; docker rename minio-old minio; docker update --restart unless-stopped minio >/dev/null; docker start minio >/dev/null
  echo "STOPPED: nothing lost, old setup restored. Send a screenshot of this."; docker logs minio --tail 5 2>&1 | grep -v -i pass
fi
