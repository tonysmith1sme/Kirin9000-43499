#!/system/bin/sh
# L5 with target verification (comm readback) followed by the cred write.
#   $1 = tag
cd /data/local/tmp || exit 1
TAG=${1:-v}
LOG=/data/local/tmp/vf_$TAG.log
env GLK_L5=1 GLK_L5_VERIFY=1 GLK_SIGKICK=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 \
    timeout 300 ./glkM5 --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
echo "rc=$?"
grep -aE 'L5 verify|route verdict|child uid|VICTIM IS' "$LOG" | tail -4
