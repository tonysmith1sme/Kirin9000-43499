#!/system/bin/sh
cd /data/local/tmp
echo "boot_id: $(cat /proc/sys/kernel/random/boot_id)  uptime: $(cut -d' ' -f1 /proc/uptime)"
rm -f gl6.log
timeout 240 ./ghostlock.b6 --load-prebuilt-profile ./profile.bin > gl6.log 2>&1
echo "rc=$?"
echo "bytes=$(wc -c < gl6.log)"
echo "=== head"
head -12 gl6.log
echo "=== tail"
tail -25 gl6.log
echo "boot_id: $(cat /proc/sys/kernel/random/boot_id)  uptime: $(cut -d' ' -f1 /proc/uptime)"
