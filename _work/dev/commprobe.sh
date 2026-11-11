#!/system/bin/sh
cd /data/local/tmp || exit 9
rm -f diag2.log
./ghostlock --load-prebuilt-profile ./gl/profileB.bin > diag2.log 2>&1 &
gp=$!
sleep 5
pid=$(sed -n 's/.*child_pid=\([0-9]*\).*/\1/p' diag2.log | head -1)
echo "victim pid=$pid"
echo "--- comm (before target changes are visible):"
cat /proc/$pid/comm 2>/dev/null | od -c | head -2
sleep 6
echo "--- after W2 attempt 1:"
cat /proc/$pid/comm 2>/dev/null | od -c | head -2
echo "--- log tail:"
tail -6 diag2.log
wait $gp
echo "--- rc=$?"
