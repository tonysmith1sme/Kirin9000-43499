#!/system/bin/sh
# Sanity run: oracle mode (.data target, which usually lands) with the unbuffered
# probe -- tells us whether a *complete* log is achievable at all.
#   $1 = tag
cd /data/local/tmp || exit 1
TAG=${1:-o1}
LOG=/data/local/tmp/or_$TAG.log
env GLK_L5=1 GLK_L5_ORACLE=ffffff80000000c2 GLK_SIGKICK=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 \
    timeout 300 ./glkM3 --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
echo "rc=$?"
grep -aE 'probe|L5:|child uid|oracle' "$LOG" | tail -8
