#!/system/bin/sh
cd /data/local/tmp
echo "boot_id before: $(cat /proc/sys/kernel/random/boot_id)  uptime: $(cut -d' ' -f1 /proc/uptime)"
rm -f ns2.log
T0=$(date +%s)
GLK_NO_STAMP=1 GLK_CLEAR_PANIC=1 timeout 150 ./ghostlock.clean --load-prebuilt-profile ./profile.bin > ns2.log 2>&1
rc=$?
T1=$(date +%s)
echo "rc=$rc elapsed=$((T1-T0))s bytes=$(wc -c < ns2.log)"
echo "=== tail"
tail -12 ns2.log
echo "boot_id after: $(cat /proc/sys/kernel/random/boot_id)  uptime: $(cut -d' ' -f1 /proc/uptime)"
