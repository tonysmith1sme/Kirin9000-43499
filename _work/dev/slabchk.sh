#!/system/bin/sh
echo "== slabinfo =="
head -2 /proc/slabinfo 2>&1 | cut -c1-100
for c in posix_timers_cache kmalloc-256 kmalloc-512 kmalloc-8k; do
  line=`grep "^$c " /proc/slabinfo 2>&1`
  echo "$c => $line"
done
echo "== sys kernel slab =="
ls /sys/kernel/slab 2>&1 | head -3
echo "objects: `cat /sys/kernel/slab/kmalloc-256/objects 2>&1`"
echo "== cache dir =="
ls /sys/kernel/slab/posix_timers_cache 2>&1 | head -14
