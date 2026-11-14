#!/system/bin/sh
# L5 chain with the verified choreography: sched_setattr driver + SIGUSR1 kick
# + SHIFT=4.  cred first, then pid0, each gated on the route verdict.
#   $1 = tag
cd /data/local/tmp || exit 1
TAG=${1:-g1}
LOG=/data/local/tmp/lk_$TAG.log
echo "tag=$TAG boot_id=$(cat /proc/sys/kernel/random/boot_id)"
env GLK_L5=1 GLK_SIGKICK=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 \
    timeout 600 ./glkKM --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
rc=$?
echo "rc=$rc"
grep -E 'child_pid|L5:|success=|child uid|child is root|did not report|handoff|fork' "$LOG" | tail -18
