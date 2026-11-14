#!/system/bin/sh
# boot_id oracle with an extra knob: $1 = extra env assignments, $2 = V, $3 = tag
cd /data/local/tmp || exit 1
EXTRA=$1
V=$2
TAG=${3:-x}
before=$(cat /proc/sys/kernel/random/boot_id)
env GLK_TARGET_RAW=ffffff8003f6ac44 GLK_PARENT_RAW=$V \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_DRIVE=1 GLK_ARM_CHILD=1 $EXTRA \
    timeout 120 ./glkL6 --load-prebuilt-profile ./profile.bin > /data/local/tmp/or_$TAG.log 2>&1
after=$(cat /proc/sys/kernel/random/boot_id)
echo "$TAG extra=[$EXTRA] V=$V rc=$?"
if [ "$before" = "$after" ]; then
    echo "  NOCHANGE $before"
else
    echo "  LANDED before=$before after=$after"
fi
grep -E 'route done|calls=' /data/local/tmp/or_$TAG.log | tail -2
