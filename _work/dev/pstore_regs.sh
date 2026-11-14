#!/system/bin/sh
f=/sys/fs/pstore/console-ramoops-0
sed -n '4040,4180p' "$f"
