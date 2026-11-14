#!/system/bin/sh
# Control: same arm_child recipe as the L5 chain, but with the boot_id oracle.
#   $1 = T (target)  $2 = V (value)  $3 = tag
cd /data/local/tmp || exit 1
T=$1
V=$2
TAG=${3:-c}
LOG=/data/local/tmp/ctl_$TAG.log
echo "boot_id_before=$(cat /proc/sys/kernel/random/boot_id)"
env GLK_TARGET_RAW=$T GLK_PARENT_RAW=$V \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_DRIVE=1 GLK_ARM_CHILD=1 \
    timeout 120 ./glkL6 --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
echo "tag=$TAG rc=$?"
echo "boot_id_after =$(cat /proc/sys/kernel/random/boot_id)"
grep -E 'arm_child|route done|stamp:' "$LOG" | tail -4
