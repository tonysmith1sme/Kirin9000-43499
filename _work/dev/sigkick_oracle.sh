#!/system/bin/sh
# Oracle run with the nova6 5.10 choreography: sched_setattr driver (no
# GLK_DRIVE) + SIGUSR1 wake/kick.
#   $1 = shift  $2 = V  $3 = tag
cd /data/local/tmp || exit 1
SHIFT=${1:--2}
V=${2:-ffffff8000000e01}
TAG=${3:-s1}
B0=$(cat /proc/sys/kernel/random/boot_id)
LOG=/data/local/tmp/sk_$TAG.log
env GLK_TARGET_RAW=ffffff8003f6ac44 GLK_PARENT_RAW=$V \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 GLK_SIGKICK=1 GLK_SHIFT=$SHIFT \
    timeout 200 ./glkKK --load-prebuilt-profile ./profile.bin > "$LOG" 2>&1
rc=$?
B1=$(cat /proc/sys/kernel/random/boot_id)
echo "tag=$TAG shift=$SHIFT rc=$rc"
echo "  before=$B0"
echo "  after =$B1"
grep -E 'sigkick|post-EDEADLK|stamp:|route done' "$LOG" | tail -6
