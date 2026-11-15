#!/system/bin/sh
# Fixed-config L5 run used by rate88.ps1.  $1 = tag (log name only).
TAG=${1:-r}
BIN=/data/local/tmp/glkM6
LOG=/data/local/tmp/rt_$TAG.log
export GLK_L5=1
export GLK_CRED_RB=1
export GLK_L5_VERIFY=0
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
cd /data/local/tmp
$BIN > $LOG 2>&1
sync
echo "=== $TAG ==="
grep -a "L5 crb:" $LOG
grep -a "child uid" $LOG
grep -a "L5: VICTIM IS uid 0" $LOG
