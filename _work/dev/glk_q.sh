#!/system/bin/sh
# Print the last crash signature compactly (avoids host-side quoting problems).
P=/sys/fs/pstore/console-ramoops-0
echo "--- log tail ---"
tail -c 300 /data/local/tmp/l5_a90.log 2>/dev/null
echo
echo "--- crash ---"
grep -n "Internal error" $P | head -2
grep -n "kernel BUG" $P | head -2
grep -n "root escalation" $P | head -2
grep -n "pc : rt_mutex" $P | head -2
grep -n "hkip_check" $P | head -2