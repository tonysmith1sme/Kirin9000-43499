#!/system/bin/sh
cd /data/local/tmp
for b in ghostlock.b6 ghostlock.new ghostlock_poc; do
  echo "=== $b"
  chmod 755 "$b" 2>/dev/null
  timeout 8 "./$b" > o.log 2>&1
  echo "rc=$?"
  echo "bytes=$(wc -c < o.log)"
  head -4 o.log
done
echo "=== old log mtime"
ls -la ghostlock.log 2>/dev/null
