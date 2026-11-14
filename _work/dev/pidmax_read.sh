#!/system/bin/sh
# Readback oracle test: write V into pid_max and read it back from userspace.
#   * T (target)  = pid_max, named by GLK_TARGET_IMAGE / GLK_TARGET_OFF
#   * V (value)   = image addr of sysctl_bootid-0x10 (writable, harmless tail)
# Expected on success: pid_max == low32(V) and boot_id[0:8] == T.
cd /data/local/tmp || exit 1
BIN=${1:-./glkUQ}
OUT=${2:-/data/local/tmp/pidmax.log}
TARGET_MODE=${3:-image}

echo "pid_max_before=$(cat /proc/sys/kernel/pid_max)"
echo "boot_id_before=$(cat /proc/sys/kernel/random/boot_id)"

if [ "$TARGET_MODE" = "image" ]; then
  ADDR_ARGS="GLK_TARGET_IMAGE=1 GLK_TARGET_OFF=3704648 GLK_PARENT_IMAGE=03eeac34"
else
  ADDR_ARGS="GLK_TARGET_RAW=ffffff8003704648 GLK_PARENT_RAW=ffffff8003eeac34"
fi

env $ADDR_ARGS \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_DRIVE=1 GLK_ARM_CHILD=1 \
    timeout 90 $BIN --load-prebuilt-profile ./profile.bin > "$OUT" 2>&1
echo "rc=$?"
echo "pid_max_after=$(cat /proc/sys/kernel/pid_max)"
echo "boot_id_after=$(cat /proc/sys/kernel/random/boot_id)"
echo "--- tail $OUT"
tail -25 "$OUT"
