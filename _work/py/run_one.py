import hashlib, subprocess, sys

local = r"ghostlock-app\build\native\ghostlock"
h = hashlib.sha256(open(local, 'rb').read()).hexdigest()[:16]
cand = sys.argv[1] if len(sys.argv) > 1 else "3ad8470"
tag = sys.argv[2] if len(sys.argv) > 2 else cand
label = cand


def sh(cmd, timeout=600):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None

for _ in range(15):
    r = sh("true", 20)
    if r and r.returncode == 0:
        break

import time
time.sleep(1)
subprocess.run(["adb", "push", local, "/data/local/tmp/glk1c"], capture_output=True)
script = r"""
cd /data/local/tmp
chmod 755 glk1c
echo "HASH $(sha256sum glk1c | cut -c1-16) local %s"
echo "BOOT $(cat /proc/sys/kernel/random/boot_id) UP $(cut -d' ' -f1 /proc/uptime)"
GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_CLEAN_POISON=1 GLK_SWEEP_IDX=0 GLK_SWEEP=%s timeout 200 ./glk1c --load-prebuilt-profile ./profile.bin > one_%s.log 2>&1
echo "rc=$? bytes=$(wc -c < one_%s.log)"
echo "setups=$(grep -c 'route setup' one_%s.log)"
echo "BOOTAFTER $(cat /proc/sys/kernel/random/boot_id) UP $(cut -d' ' -f1 /proc/uptime)"
""" % (h, cand, tag, tag, tag)
r = sh(script)
print("candidate", label)
print(r.stdout.strip() if r else "(shell dropped => this candidate FAULTED: valid anchor)")
