#!/system/bin/sh
cd /data/local/tmp
echo "boot_id before: $(cat /proc/sys/kernel/random/boot_id)"
rm -f ghostlock.log gl_run3.log
timeout 240 ./ghostlock --load-prebuilt-profile /data/local/tmp/profile.bin > gl_run3.log 2>&1
echo "rc=$?"
echo "boot_id after : $(cat /proc/sys/kernel/random/boot_id)"
echo "uptime: $(cut -d' ' -f1 /proc/uptime)"
echo "=== stdout tail"
tail -20 gl_run3.log
echo "=== O_SYNC log tail"
tail -25 ghostlock.log 2>/dev/null
