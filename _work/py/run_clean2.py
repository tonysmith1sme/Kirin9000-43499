import hashlib, subprocess, sys

local = r"ghostlock-app\build\native\ghostlock"
h = hashlib.sha256(open(local, 'rb').read()).hexdigest()

def sh(cmd, timeout=500):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None

subprocess.run(["adb", "push", local, "/data/local/tmp/glk3"], capture_output=True)
script = r"""
cd /data/local/tmp
chmod 755 glk3
echo "HASH $(sha256sum glk3 | cut -c1-16) (local %s)"
echo "BOOT $(cat /proc/sys/kernel/random/boot_id) UP $(cut -d' ' -f1 /proc/uptime)"
GLK_CLEAN=1 GLK_CLEAR_PANIC=1 timeout 150 ./glk3 --load-prebuilt-profile ./profile.bin > clean2.log 2>&1
echo "rc=$? bytes=$(wc -c < clean2.log)"
echo "routefail=$(grep -c 'route failed' clean2.log) ok=$(grep -c 'route ok' clean2.log)"
grep -E 'route (ok|failed) after|reaped|write' clean2.log | tail -4
echo "BOOTAFTER $(cat /proc/sys/kernel/random/boot_id) UP $(cut -d' ' -f1 /proc/uptime)"
""" % h[:16]
r = sh(script)
print(r.stdout.strip() if r else "(shell dropped: device rebooted during the run)")
