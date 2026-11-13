#!/system/bin/sh
echo "== buddyinfo before =="
cat /proc/buddyinfo
echo "== reclaim2 500 pairs x 20 msgs =="
/data/local/tmp/reclaim2 500 20
echo "== buddyinfo after =="
cat /proc/buddyinfo
echo "== slabinfo key caches =="
for c in posix_timers_cache kmalloc-512 kmalloc-1k; do grep "^$c " /proc/slabinfo; done
