import hashlib, subprocess, time, sys

local = r"ghostlock-app\build\native\ghostlock"
h = hashlib.sha256(open(local, 'rb').read()).hexdigest()

def sh(cmd, timeout=300):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None

print("hash on device now:", sh("sha256sum /data/local/tmp/ghostlock.clean 2>/dev/null || md5sum /data/local/tmp/ghostlock.clean").stdout.strip())
print("local:", h)

# fresh copy under a new name, verify, then run immediately in the same shell
subprocess.run(["adb", "push", local, "/data/local/tmp/glk2"], capture_output=True)
script = r"""
cd /data/local/tmp
chmod 755 glk2
echo "HASH $(sha256sum glk2)"
echo "BOOT $(cat /proc/sys/kernel/random/boot_id) UP $(cut -d' ' -f1 /proc/uptime)"
GLK_NO_STAMP=1 GLK_CLEAR_PANIC=1 timeout 120 ./glk2 --load-prebuilt-profile ./profile.bin > ns4.log 2>&1
echo "rc=$? bytes=$(wc -c < ns4.log)"
head -4 ns4.log
echo "BOOTAFTER $(cat /proc/sys/kernel/random/boot_id) UP $(cut -d' ' -f1 /proc/uptime)"
"""
r = sh(script, 400)
print(r.stdout.strip() if r else "(shell dropped: device rebooted during the run)")
