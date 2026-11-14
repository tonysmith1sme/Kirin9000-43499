#!/system/bin/sh
f=/sys/fs/pstore/console-ramoops-0
echo "=== matches"
grep -nE "Unable to handle|Internal error|kernel BUG|Oops|BUG:|Call trace|Kernel panic|pc :|lr :|sp :" "$f" | head -30
echo "=== last 200 lines before the blackbox block"
n=$(grep -n "blackbox" "$f" | head -1 | cut -d: -f1)
echo "first blackbox line: $n"
if [ -n "$n" ]; then
  start=$((n - 200))
  [ $start -lt 1 ] && start=1
  sed -n "${start},${n}p" "$f"
fi
