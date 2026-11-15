#!/system/bin/sh
# L5 via a fresh proxy child, trying the four possible high halves of the linear
# address; verification is free via /proc/<pid>/status.
#   $1 = tag
cd /data/local/tmp || exit 1
TAG=${1:-y1}
LOG=/data/local/tmp/py_$TAG.log
echo "tag=$TAG boot_id=$(cat /proc/sys/kernel/random/boot_id)"
env GLK_L5=1 GLK_L5_PROXY=1 GLK_SIGKICK=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 \
    timeout 600 ./glkKZ --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
echo "rc=$?"
grep -E 'child_pid|L5 proxy|success=' "$LOG" | tail -14
