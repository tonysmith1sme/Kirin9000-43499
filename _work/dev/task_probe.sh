#!/system/bin/sh
# Probe whether child_task is really the victim: leaf-zero comm + 'M' readback.
#   $1 = tag
cd /data/local/tmp || exit 1
TAG=${1:-p1}
LOG=/data/local/tmp/probe_$TAG.log
env GLK_TASK_PROBE=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_DRIVE=1 GLK_ARM_CHILD=1 \
    timeout 400 ./glkKG --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
rc=$?
echo "tag=$TAG rc=$rc"
grep -E 'child_pid|PROBE|perf task' "$LOG" | tail -14
