#!/system/bin/sh
# One matrix cell.  $1 = the whole GLK_* env string, $2 = V, $3 = tag.
# Verdict line lands in /data/local/tmp/matrix.log so a panic cannot eat it.
cd /data/local/tmp || exit 1
ENVS=$1
V=${2:-ffffff8000000031}
TAG=${3:-m0}
before=$(cat /proc/sys/kernel/random/boot_id)
env GLK_TARGET_RAW=ffffff8003f6ac44 GLK_PARENT_RAW=$V $ENVS \
    timeout 120 ./glkL6 --load-prebuilt-profile ./profile.bin > /data/local/tmp/mx_$TAG.log 2>&1
rc=$?
after=$(cat /proc/sys/kernel/random/boot_id)
last=$(grep -o 'T+[0-9]*ms' /data/local/tmp/mx_$TAG.log | tail -1)
if [ "$before" = "$after" ]; then
    VERDICT=NOCHANGE
else
    VERDICT="LANDED after=$after"
fi
echo "CELL $TAG rc=$rc $VERDICT last=$last envs=[$ENVS]" >> /data/local/tmp/matrix.log
echo "CELL $TAG rc=$rc $VERDICT last=$last"
