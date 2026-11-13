#!/system/bin/sh
cd /data/local/tmp
chmod 755 ghostlock.b6
bb=$(cat /proc/sys/kernel/random/boot_id)
echo "BB=$bb"
timeout 150 ./ghostlock.b6 --load-prebuilt-profile ./profile.bin > /dev/null 2>&1
echo "RC=$?"
ba=$(cat /proc/sys/kernel/random/boot_id)
echo "BA=$ba"
if [ "$bb" = "$ba" ]; then echo "SURVIVED"; else echo "DIED"; fi
