#!/system/bin/sh
# One L5 attempt: cred=init_cred first, then HKIP pid0, SHIFT=4, 8 tries each.
#   $1 = tag
cd /data/local/tmp || exit 1
TAG=${1:-a}
LOG=/data/local/tmp/kd_$TAG.log
B0=$(cat /proc/sys/kernel/random/boot_id)
env GLK_L5=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_DRIVE=1 GLK_ARM_CHILD=1 \
    timeout 400 ./glkKD --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
rc=$?
echo "tag=$TAG rc=$rc boot_id=$B0"
grep -E 'child_pid|child uid|child is root|did not report|L5: route verdict|handoff|W3' "$LOG" | tail -12
