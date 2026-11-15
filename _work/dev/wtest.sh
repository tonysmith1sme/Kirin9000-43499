#!/system/bin/sh
# Three-way store test: does a store into the victim's task_struct execute?
#   $1 = tag  $2 = extra env (e.g. "GLK_TWO_PASS=16" or "GLK_CLEAN=0")
cd /data/local/tmp || exit 1
TAG=${1:-a}
EXTRA=$2
LOG=/data/local/tmp/x_$TAG.log
env GLK_L5=1 GLK_TASK_WTEST=1 GLK_SIGKICK=1 GLK_SHIFT=${SHIFT:-4} \
    GLK_CLEAN=${CLEAN:-1} GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=${ONE_CALL:-1} GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 $EXTRA \
    timeout 400 ./glkM1 --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
echo "rc=$?"
grep -E 'child_pid|L5 wtest' "$LOG" | tail -4
