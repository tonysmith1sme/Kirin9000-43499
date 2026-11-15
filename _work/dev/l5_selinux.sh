#!/system/bin/sh
# Round 90 SELinux channel test: leaf-zero the selinux_state bool, then judge the
# window from the errno of a write the policy refuses (never from the enforcing
# query, which reads a constant 1 on this build).
#   before relaxing, "/data/misc/gl_selinux_probe" answers EACCES
#   once the window is open it answers EPERM or succeeds
# GLK_SELINUX_OFF overrides the byte offset (default 0x03ebb068 + 2).
BIN=/data/local/tmp/glkM7
LOG=/data/local/tmp/l5_se90.log
export GLK_L5=1
export GLK_SELINUX_RELAX=1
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
export GLK_LOCK_ZEROSLOT=1
export GLK_TIF_FIX=1
export GLK_SLOT_FILE=/data/local/tmp/gl.slot
cd /data/local/tmp
timeout 600 $BIN --load-prebuilt-profile ./profile.bin > $LOG 2>&1
sync
echo "=== selinux channel ==="
grep -a "L5 selinux:" $LOG
grep -a "child uid" $LOG
