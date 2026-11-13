#!/system/bin/sh
cd /data/local/tmp
echo "boot_id: $(cat /proc/sys/kernel/random/boot_id)  uptime: $(cut -d' ' -f1 /proc/uptime)"
echo "=== force-attack run (30s cap, output to console)"
timeout 30 ./ghostlock --load-prebuilt-profile ./profile.bin --force-attack 2>&1 | head -40
echo "rc=$?"
echo "=== new debug logs?"
ls -t /sdcard/Download/ghostlock-debug-log/ 2>/dev/null | head -3
echo "boot_id after: $(cat /proc/sys/kernel/random/boot_id)  uptime: $(cut -d' ' -f1 /proc/uptime)"
