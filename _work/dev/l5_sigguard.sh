#!/system/bin/sh
# Round 97: keep SIGUSR1 blocked for the route (GLK_SIGGUARD) so no rt_sigframe
# is pushed over the fd_set stamp, then U -> cred -> S.
BIN=/data/local/tmp/glkMK
LOG=/data/local/tmp/l5_r99.log
export GLK_L5=1
export GLK_HKIP_UNSHARE=1
export GLK_GID_COMMIT=1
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
echo "=== round97 verdicts ==="
grep -a "SIGUSR1 blocked" $LOG
grep -a "stamp:" $LOG | tail -1
grep -a "L5 unshare:" $LOG
grep -a "gid commit:" $LOG
grep -a "child uid" $LOG
grep -a "VICTIM IS uid 0" $LOG