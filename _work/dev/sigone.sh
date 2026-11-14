#!/system/bin/sh
cd /data/local/tmp || exit 1
chmod 755 glkZ
BB=$(cat /proc/sys/kernel/random/boot_id)
echo "BB=$BB"
GLK_NO_STAMP=1 GLK_SIGRETURN=1 GLK_SIGRETURN_AT="$1" timeout 120 ./glkZ --load-prebuilt-profile ./profile.bin 2>&1 | grep -E "sigreturn|route done|stamp" | head -4
BA=$(cat /proc/sys/kernel/random/boot_id)
echo "BA=$BA"
if [ "$BB" = "$BA" ]; then echo "RESULT=SURVIVED"; else echo "RESULT=DIED"; fi
