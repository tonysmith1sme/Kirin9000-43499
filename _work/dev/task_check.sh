#!/system/bin/sh
# Single-write validity check of perf's child_task (comm overwrite + readback).
#   $1 = tag
cd /data/local/tmp || exit 1
TAG=${1:-c1}
LOG=/data/local/tmp/ck_$TAG.log
env GLK_L5=1 GLK_TASK_CHECK=1 GLK_SIGKICK=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 \
    timeout 400 ./glkKS --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
echo "rc=$?"
grep -E 'child_pid|L5 check|L5:|child uid|VICTIM IS|success=' "$LOG" | tail -10
