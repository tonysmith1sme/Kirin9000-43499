#!/system/bin/sh
# Identify which task perf's leak points at (read its comm).
#   $1 = tag
cd /data/local/tmp || exit 1
TAG=${1:-i1}
LOG=/data/local/tmp/id_$TAG.log
env GLK_L5=1 GLK_TASK_ID=1 GLK_SIGKICK=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 \
    timeout 400 ./glkL8 --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
echo "rc=$?"
grep -E 'child_pid|L5 id' "$LOG" | tail -6
