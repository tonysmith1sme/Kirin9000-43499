#!/system/bin/sh
# $1 = env prefix for the run, $2 = log name
cd /data/local/tmp || exit 9
chmod 755 ghostlock
rm -f "$2"
env $1 ./ghostlock --load-prebuilt-profile ./profileN.bin > "$2" 2>&1
echo "rc=$?" >> "$2"
echo "--- key lines:"
grep -a -e 'route setup' -e 'pre-select' -e 'post-select' -e 'route done' -e 'CMP_REQUEUE' -e 'PI route' -e 'uid' -e 'W2' "$2" | head -10
echo "--- uptime:"; cat /proc/uptime
