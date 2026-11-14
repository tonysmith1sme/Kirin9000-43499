#!/system/bin/sh
# One L5 attempt with the geometry that actually landed (GLK_SHIFT=4).
#   $1 = tag  $2 = extra env
cd /data/local/tmp || exit 1
TAG=${1:-a}
EXTRA=$2
LOG=/data/local/tmp/l8_$TAG.log
echo "--- begin $TAG extra=[$EXTRA] boot_id=$(cat /proc/sys/kernel/random/boot_id)"
env GLK_L5=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_DRIVE=1 GLK_ARM_CHILD=1 $EXTRA \
    timeout 240 ./glkL8 --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
echo "rc=$? tag=$TAG"
grep -E 'L5|child_pid|child uid|child is root|retiring|handoff|route verdict' "$LOG" | tail -30
