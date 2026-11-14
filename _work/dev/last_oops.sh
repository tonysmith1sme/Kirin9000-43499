#!/system/bin/sh
f=/sys/fs/pstore/console-ramoops-0
echo "=== signature"
grep -nE "Unable to handle|Internal error|kernel BUG|Oops|pc : rt_|lr : rt_|Kernel panic" "$f" | head -12
echo "=== registers"
n=$(grep -n "Internal error" "$f" | head -1 | cut -d: -f1)
if [ -n "$n" ]; then
  start=$((n - 2))
  end=$((n + 55))
  sed -n "${start},${end}p" "$f"
fi
