#!/system/bin/sh
# One alias-mode run against a chosen target/value pair, then report the
# user-visible readback slots.
#   $1 = T (target address, hex)   $2 = V (value address, hex)   $3 = tag
cd /data/local/tmp || exit 1
T=$1
V=$2
TAG=${3:-run}
LOG=/data/local/tmp/alias_$TAG.log
env GLK_TARGET_RAW=$T GLK_PARENT_RAW=$V \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_DRIVE=1 GLK_ARM_CHILD=1 \
    timeout 120 ./glkUQ --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
rc=$?
echo "tag=$TAG rc=$rc"
echo "pid_max=$(cat /proc/sys/kernel/pid_max)"
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
grep 'arm_child' "$LOG" | tail -1
