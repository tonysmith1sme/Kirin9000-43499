#!/system/bin/sh
cd /data/local/tmp
echo "boot_id before: $(cat /proc/sys/kernel/random/boot_id)  uptime: $(cut -d' ' -f1 /proc/uptime)"
echo "kptr_restrict=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)"
rm -f nostamp.log
T0=$(date +%s)
GLK_NO_STAMP=1 GLK_CLEAR_PANIC=1 timeout 200 ./ghostlock.clean --load-prebuilt-profile ./profile.bin > nostamp.log 2>&1
rc=$?
T1=$(date +%s)
echo "rc=$rc elapsed=$((T1-T0))s bytes=$(wc -c < nostamp.log)"
echo "=== relevant lines"
grep -nE "W1|W2|cred|pselect|route|house|panic|uid|attrib|boot_id" nostamp.log | tail -22
echo "=== tail"
tail -6 nostamp.log
echo "boot_id after : $(cat /proc/sys/kernel/random/boot_id)  uptime: $(cut -d' ' -f1 /proc/uptime)"
echo "kptr_restrict=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)"
