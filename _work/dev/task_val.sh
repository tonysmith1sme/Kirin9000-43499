#!/system/bin/sh
# Validate child_task: value-arm write into task->comm, then 'M' readback.
# comm_len 15 => child_task is not the victim's task_struct.
#   $1 = tag
cd /data/local/tmp || exit 1
TAG=${1:-p1}
LOG=/data/local/tmp/tp_$TAG.log
env GLK_TASK_PROBE=comm GLK_SIGKICK=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 \
    timeout 400 ./glkKN --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
echo "rc=$?"
grep -E 'child_pid|PROBE|success=' "$LOG" | tail -10
