#!/system/bin/sh
# One test = one reboot + one run.  $1 = env assignments, $2 = log name.
cd /data/local/tmp || exit 9
chmod 755 ghostlock
rm -f "$2"
env $1 LD_PRELOAD=/data/local/tmp/logsink.so ./ghostlock \
    --load-prebuilt-profile ./profileN.bin > "$2" 2>&1
echo "rc=$?" >> "$2"
sleep 1
echo "--- last lines:"
tail -6 "$2" | cat -v | sed 's/\^\[\[[0-9]*m//g'
echo "--- uptime (reset => panic):"; cat /proc/uptime
