cd /data/local/tmp
: > p2.log
GLK_POISON=1 ./ghostlock --load-prebuilt-profile ./gl/pb_m2.bin > p2.log 2>&1
echo rc=$? >> p2.log
grep -a -e 'route setup' -e 'route done' -e 'cannot place' p2.log | head -6
cat /proc/uptime