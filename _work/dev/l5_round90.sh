#!/system/bin/sh
# Round 90 main run: fresh zero window per walk (GLK_LOCK_ZEROSLOT) + TIF fix
# before the carrier.  Both are default-on inside the L5 block; they are set
# explicitly here so the log shows the recipe.
# Read the verdict lines in this order:
#   "zero window index=N addr=..."   <- a fresh window per write (N must grow)
#   "L5 crb: ... => STORE EXECUTED"  <- the slab store really ran
#   "child uid = N"                  <- end-to-end verdict
BIN=/data/local/tmp/glkM7
LOG=/data/local/tmp/l5_r90.log
export GLK_L5=1
export GLK_CRED_RB=1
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
echo "=== round90 verdicts ==="
grep -a "zero window" $LOG
grep -a "L5 crb:" $LOG
grep -a "child uid" $LOG
grep -a "L5: VICTIM IS uid 0" $LOG
echo "=== slot ledger ==="
cat /data/local/tmp/gl.slot 2>/dev/null
