#!/system/bin/sh
# durable-log run: LD_PRELOAD the fsync shim so the last line before a panic survives
cd /data/local/tmp || exit 9
chmod 755 ghostlock
rm -f e.log
LD_PRELOAD=/data/local/tmp/logsink.so ./ghostlock --load-prebuilt-profile ./profileN.bin > e.log 2>&1
echo "rc=$?" >> e.log
echo "--- tail:"; tail -14 e.log | cat -v | sed 's/\^\[\[[0-9]*m//g'
echo "--- uptime:"; cat /proc/uptime
