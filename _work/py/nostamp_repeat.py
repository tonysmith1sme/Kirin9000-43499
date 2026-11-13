import subprocess, time, sys

def sh(cmd, timeout=300):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None

def wait_device(rounds=18):
    for _ in range(rounds):
        r = sh("true", 20)
        if r and r.returncode == 0:
            return True
        time.sleep(10)
    return False

SCRIPT = r"""
cd /data/local/tmp
b=$(cat /proc/sys/kernel/random/boot_id)
u=$(cut -d' ' -f1 /proc/uptime)
echo "BOOT $b UP $u"
GLK_NO_STAMP=1 GLK_CLEAR_PANIC=1 timeout 150 ./ghostlock.clean --load-prebuilt-profile ./profile.bin > ns_%d.log 2>&1
echo "rc=$? bytes=$(wc -c < ns_%d.log)"
b2=$(cat /proc/sys/kernel/random/boot_id)
echo "BOOTAFTER $b2"
"""

for i in (2, 3):
    if not wait_device():
        print("device never came back before run", i)
        sys.exit(1)
    r = sh(SCRIPT % (i, i), 400)
    print("--- run", i)
    print(r.stdout.strip() if r else "(no output: device dropped)")
    st = sh("cat /proc/sys/kernel/random/boot_id; cut -d' ' -f1 /proc/uptime", 30)
    print("state:", st.stdout.strip() if st else "?")
