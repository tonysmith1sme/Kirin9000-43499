#!/system/bin/sh
# Re-run the child_task validity check with the *correct* comm offset (0x810,
# recovered from __set_task_comm: `add x22, x19, #0x810` before strscpy_pad).
#   $1 = tag  $2 = comm offset hex
cd /data/local/tmp || exit 1
TAG=${1:-e1}
CO=${2:-810}
LOG=/data/local/tmp/ce_$TAG.log
env GLK_L5=1 GLK_TASK_CHECK=1 GLK_COMM_OFF=$CO GLK_SIGKICK=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 \
    timeout 400 ./glkKT --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
echo "rc=$?"
grep -E 'child_pid|L5 check|comm_off|success=' "$LOG" | tail -8
