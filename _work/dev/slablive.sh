#!/system/bin/sh
show() {
  echo "-- $1 --"
  for c in posix_timers_cache kmalloc-256 kmalloc-1k task_struct signal_cache sighand_cache; do
    grep "^$c " /proc/slabinfo
  done
}
show base
i=1
while [ $i -le 150 ]; do
  sleep 3 &
  i=$((i+1))
done
sleep 1
show "with 150 extra procs"
wait
sleep 1
show "after reap"
