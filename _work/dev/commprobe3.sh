#!/system/bin/sh
cd /data/local/tmp || exit 9
chmod 755 ghostlock
rm -f diag3.log
./ghostlock --load-prebuilt-profile ./gl/profileN.bin > diag3.log 2>&1 &
sleep 6
pid=$(sed -n 's/.*child_pid=\([0-9]*\).*/\1/p' diag3.log | head -1)
echo "victim=$pid"
echo "--- comm now:"
cat /proc/$pid/comm 2>/dev/null | od -c | head -2
sleep 8
echo "--- comm after W2 attempt 1:"
cat /proc/$pid/comm 2>/dev/null | od -c | head -2
echo "--- log tail:"
tail -4 diag3.log | cat -v | sed 's/\^\[\[[0-9]*m//g'
