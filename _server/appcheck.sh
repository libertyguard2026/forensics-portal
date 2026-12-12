#!/usr/bin/env bash
# Step 1 of moving the Liberty Guard app to this server: makes a backup of the old app copy and shows the server's size.
# Changes nothing else. Run with:  bash ~/forensics-portal/_server/appcheck.sh
APP="$HOME/Liberty-guard-"; B="$HOME/backups"; D="$(date +%Y%m%d-%H%M)"; mkdir -p "$B"; chmod 700 "$B"
echo "== BACKUP =="
tar czf "$B/liberty-guard-app-$D.tgz" -C "$APP" --exclude=node_modules --exclude=storage . 2>/dev/null && echo "App backup: $B/liberty-guard-app-$D.tgz ($(du -h "$B/liberty-guard-app-$D.tgz" | cut -f1))"
chmod 600 "$B"/*.tgz 2>/dev/null
echo "== SERVER SIZE =="
echo "CPU cores: $(nproc)"; free -h | awk 'NR<=2'; df -h / | awk 'NR==2{print "Disk: "$2" total, "$3" used, "$4" free"}'
echo "== WHAT USES SPACE =="
du -sh "$APP/storage" "$APP/data" "$APP/node_modules" 2>/dev/null
docker exec minio sh -c 'du -sh /data 2>/dev/null' 2>/dev/null | sed 's#^#MinIO evidence storage: #'
echo "== PROGRAMS =="
echo "Node: $(node -v 2>/dev/null)  npm: $(npm -v 2>/dev/null)"
pm2 jlist 2>/dev/null | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{for(const p of JSON.parse(s))console.log(p.name+": "+p.pm2_env.status+", memory "+Math.round((p.monit.memory||0)/1048576)+" MB")}catch(e){}})'
docker stats --no-stream --format "{{.Name}}: memory {{.MemUsage}}" 2>/dev/null
echo "== OPEN PORTS =="
ss -ltnp 2>/dev/null | awk 'NR>1{print $4}' | sed 's/.*://' | sort -n | uniq | tr '\n' ' '; echo
echo "== WEB ADDRESSES (Caddy) =="
grep -E '^[a-z0-9.-]+\.[a-z]+ *\{' /etc/caddy/Caddyfile 2>/dev/null
echo "== DONE =="
