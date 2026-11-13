#!/system/bin/sh
cd /data/local/tmp
echo "=== A: bogus path"
timeout 10 ./ghostlock --load-prebuilt-profile /nope.bin > a.log 2>&1; echo "rc=$?"; head -3 a.log
echo "=== B: gate-64560-select.glk1"
timeout 10 ./ghostlock --load-prebuilt-profile ./gate-64560-select.glk1 > b.log 2>&1; echo "rc=$?"; head -5 b.log
echo "=== C: profile.bin, no pipe, direct file"
timeout 20 ./ghostlock --load-prebuilt-profile ./profile.bin --force-attack > c.log 2>&1; echo "rc=$?"; wc -c c.log; head -12 c.log
echo "=== D: with --dump-kernel-log"
timeout 20 ./ghostlock --load-prebuilt-profile ./profile.bin --dump-kernel-log /data/local/tmp/klog > d.log 2>&1; echo "rc=$?"; wc -c d.log; head -12 d.log
echo "boot_id: $(cat /proc/sys/kernel/random/boot_id) uptime: $(cut -d' ' -f1 /proc/uptime)"
