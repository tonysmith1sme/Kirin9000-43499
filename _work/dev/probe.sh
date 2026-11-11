#!/system/bin/sh
cd /data/local/tmp/gl || exit 9
rm -f u.log
./ghostlock > u.log 2>&1
rc=$?
echo "rc=$rc" >> u.log
wc -c u.log
cat u.log
