#!/system/bin/sh
echo "=== pstore / ramoops"
ls -la /sys/fs/pstore 2>&1 | head -6
for f in /sys/fs/pstore/console-ramoops* /sys/fs/pstore/dmesg-ramoops* /proc/last_kmsg /sys/kernel/last_kmsg; do
  [ -e "$f" ] && echo "EXISTS $f" && (head -c 200 "$f" 2>&1 | head -3)
done
echo "=== kmsg / dmesg"
for f in /dev/kmsg /proc/kmsg /dev/kmsg_debug; do
  [ -e "$f" ] && echo "EXISTS $f" && (head -c 120 "$f" 2>&1 | head -2)
done
echo "=== tracefs / debugfs"
ls -la /sys/kernel/tracing 2>&1 | head -4
ls -la /sys/kernel/debug 2>&1 | head -4
echo "=== huawei log nodes"
ls -la /dev/hwlog* /dev/block/by-name/* 2>/dev/null | head -12
echo "=== can we read any by-name partition?"
for p in /dev/block/by-name/kernel /dev/block/by-name/ramoops /dev/block/by-name/log; do
  [ -e "$p" ] && (dd if=$p bs=64 count=1 2>/dev/null | wc -c) && echo "  read-ok $p"
done
echo "=== logcat has kernel lines?"
logcat -d -b kernel 2>&1 | head -3
logcat -d 2>/dev/null | grep -c "Kernel panic\|Internal error\|Unable to handle"
