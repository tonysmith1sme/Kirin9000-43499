#!/system/bin/sh
# Round 103: the minimal HKIP-safe chain.
#   unshare(CLONE_NEWUSER)  -> lights the per-pid uid_root bit through the HVC
#   task->cred = &init_cred -> uid 0 (value arm, proven to land)
#   getuid()                -> read-only, no cred copy, no fork
# Nothing here calls prepare_creds()/copy_process(), which are the only callers
# of hkip_check_xid_root(), so the gid branch (init_cred's gid is 0) is never
# evaluated.  GLK_GID_COMMIT is deliberately absent: that commit is exactly what
# tripped the gid BUG in §97.
export GLK_L5=1
export GLK_HKIP_UNSHARE=1
export GLK_SIGKICK=1
export GLK_SIGGUARD=1
export GLK_NO_PUNCH=1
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
export GLK_NO_TIF_FIX=1
export GLK_SLOT_FILE=/data/local/tmp/gl.slot
cd /data/local/tmp
timeout 300 ./glkMR --load-prebuilt-profile ./profile.bin > /data/local/tmp/l5_r110.log 2>&1
sync
