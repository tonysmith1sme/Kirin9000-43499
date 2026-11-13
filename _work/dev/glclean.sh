#!/system/bin/sh
cd /data/local/tmp
echo "boot_id: $(cat /proc/sys/kernel/random/boot_id)  uptime: $(cut -d' ' -f1 /proc/uptime)"
echo "panic_on_oops: $(cat /proc/sys/kernel/panic_on_oops 2>/dev/null)"
rm -f glc.log
T0=$(date +%s)
GLK_CLEAN=1 timeout 200 ./ghostlock.clean --load-prebuilt-profile ./profile.bin > glc.log 2>&1
rc=$?
T1=$(date +%s)
echo "rc=$rc elapsed=$((T1-T0))s bytes=$(wc -c < glc.log)"
echo "=== head"
head -14 glc.log
echo "=== tail"
tail -18 glc.log
echo "boot_id: $(cat /proc/sys/kernel/random/boot_id)  uptime: $(cut -d' ' -f1 /proc/uptime)"
echo "panic_on_oops: $(cat /proc/sys/kernel/panic_on_oops 2>/dev/null)"
