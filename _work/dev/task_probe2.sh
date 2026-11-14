#!/system/bin/sh
# Same comm probe, but with the lock window moved to empty_zero_page so
# lock->waiters.rb_leftmost (+0x10) is 0 and rb_erase_cached() skips rb_next().
#   $1 = tag  $2 = extra env
cd /data/local/tmp || exit 1
TAG=${1:-z1}
EXTRA=$2
LOG=/data/local/tmp/probe_$TAG.log
env GLK_TASK_PROBE=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_DRIVE=1 GLK_ARM_CHILD=1 $EXTRA \
    timeout 400 ./glkKG --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
rc=$?
echo "tag=$TAG rc=$rc extra=[$EXTRA]"
grep -E 'child_pid|PROBE|perf task' "$LOG" | tail -10
