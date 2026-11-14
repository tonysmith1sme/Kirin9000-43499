#!/system/bin/sh
# Alternate the old and new binaries on the boot_id oracle, several times.
# A landing flips boot_id to the little-endian bytes of V.
cd /data/local/tmp || exit 1
T=ffffff8003f6ac44
run_one() {
    BIN=$1
    V=$2
    TAG=$3
    before=$(cat /proc/sys/kernel/random/boot_id)
    env GLK_TARGET_RAW=$T GLK_PARENT_RAW=$V \
        GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
        GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
        GLK_DRIVE=1 GLK_ARM_CHILD=1 \
        timeout 120 ./$BIN --load-prebuilt-profile ./profile.bin > /data/local/tmp/ab_$TAG.log 2>&1
    after=$(cat /proc/sys/kernel/random/boot_id)
    if [ "$before" = "$after" ]; then
        echo "$TAG $BIN V=$V NOCHANGE"
    else
        echo "$TAG $BIN V=$V LANDED before=$before after=$after"
    fi
}
i=1
while [ $i -le 3 ]; do
    run_one glkUQ ffffff800000000$i "q$i"
    run_one glkL6 ffffff800000000$i "l$i"
    i=$((i + 1))
done
echo done
