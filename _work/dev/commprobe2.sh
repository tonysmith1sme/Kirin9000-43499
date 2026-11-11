cd /data/local/tmp || exit 9
rm -f diag3.log
./ghostlock --load-prebuilt-profile ./gl/profileN.bin > diag3.log 2>&1 &
gp=$!
sleep 6
pid=$(sed -n 's/.*child_pid=\([0-9]*\).*/\1/p' diag3.log | head -1)
echo victim=$pid
cat /proc/$pid/comm 2>/dev/null | od -c | head -2
sleep 8
echo after:
cat /proc/$pid/comm 2>/dev/null | od -c | head -2
tail -3 diag3.log