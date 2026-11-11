#!/system/bin/sh
cd /data/local/tmp || exit 9
: > poison.log
GLK_POISON=1 ./ghostlock --load-prebuilt-profile ./gl/profileB.bin > poison.log 2>&1
echo "rc=$?" >> poison.log
grep -a -e 'route setup' -e 'route done' -e 'child uid' -e 'W2' poison.log | head -8
echo "--- uptime:"; cat /proc/uptime
