#!/system/bin/sh
f=/sys/fs/pstore/console-ramoops-0
sig=$(grep -n "Unable to handle" "$f" | head -3)
echo "=== signatures"; echo "$sig"
ln=$(echo "$sig" | head -1 | cut -d: -f1)
if [ -n "$ln" ]; then
  s=$((ln - 2)); e=$((ln + 40))
  echo "=== context"
  sed -n "${s},${e}p" "$f" | grep -E "Unable|pc :|lr :|x2[0-9]:|x1[0-9]:|x[0-9] :|sp :"
fi
