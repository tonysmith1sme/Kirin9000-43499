#!/system/bin/sh
cd /data/local/tmp || exit 1
for m in perf ptmx pipe xattr; do
  echo "### $m"
  ./media $m 800 192
done
