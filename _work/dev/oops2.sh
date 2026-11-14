#!/system/bin/sh
f=/sys/fs/pstore/console-ramoops-0
ls -la /sys/fs/pstore/ 2>/dev/null | head
echo "=== size"; wc -c "$f"
echo "=== signatures"
grep -n "Kernel panic" "$f" | tail -3
grep -n "Internal error" "$f" | tail -3
grep -n "Unable to handle" "$f" | tail -3
grep -n "BUG" "$f" | tail -5
echo "=== tail"
tail -c 3000 "$f"
