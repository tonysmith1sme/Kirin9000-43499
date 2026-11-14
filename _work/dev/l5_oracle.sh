#!/system/bin/sh
# L5 two-write oracle: both stores aim at the two halves of boot_id, so one run
# answers "do two value writes with different T/V land in the same process?".
#   $1 = tag  $2 = extra env
cd /data/local/tmp || exit 1
TAG=${1:-o1}
EXTRA=$2
LOG=/data/local/tmp/o9_$TAG.log
B0=$(cat /proc/sys/kernel/random/boot_id)
env GLK_L5=1 GLK_L5_ORACLE=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_DRIVE=1 GLK_ARM_CHILD=1 $EXTRA \
    timeout 240 ./glkL9 --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
rc=$?
B1=$(cat /proc/sys/kernel/random/boot_id)
echo "tag=$TAG rc=$rc before=$B0 after=$B1"
grep -E 'L5: HKIP pid0|L5: cred|oracle:' "$LOG" | tail -6
