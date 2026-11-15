#!/system/bin/sh
# Round 105: the 搂90 recipe that actually landed the store, plus the two new
# post-store guards (NO_PID0, L5_PARK).
# Deliberately absent: GLK_SIGGUARD (blocking SIGUSR1 removes the signal frame the
# fd_set geometry depends on, 搂98.3), GLK_NO_PUNCH, GLK_GHOST_DISARM and
# GLK_NO_UNLOCK -- each of those was added after the last successful landing.
export GLK_L5=1
export GLK_HKIP_UNSHARE=1
export GLK_PARK_AFTER_STORE=1
export GLK_NO_PID0=1
export GLK_CRED_RB=1
export GLK_SIGKICK=1
export GLK_SHIFT=${SHIFT:-4}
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
export GLK_GHOST_DISARM=1
export GLK_TIF_FIX=1
export GLK_SLOT_FILE=/data/local/tmp/gl.slot
cd /data/local/tmp
timeout 300 ./glkMW --load-prebuilt-profile ./profile.bin > /data/local/tmp/l5_r123.log 2>&1
echo "rc=$?" > /data/local/tmp/l5_r123.rc
sync
