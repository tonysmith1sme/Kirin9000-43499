#!/system/bin/sh
# L5 chain with parameter overrides; the verdict line + "child uid" are the
# measurement (SIGPIPE is ignored now, so the log is always complete).
#   $1 = tag   $2 = extra env (single string, may be empty)
cd /data/local/tmp || exit 1
TAG=${1:-v}
EXTRA=$2
LOG=/data/local/tmp/lv_$TAG.log
env GLK_L5=1 GLK_SIGKICK=1 GLK_SHIFT=${SHIFT:-4} \
    GLK_CLEAN=${CLEAN:-1} GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=${ONE_CALL:-1} GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 $EXTRA \
    timeout 300 ./glkM4 --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
echo "rc=$?"
grep -aE 'route verdict|child uid|VICTIM IS' "$LOG" | tail -3
