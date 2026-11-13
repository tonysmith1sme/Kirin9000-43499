import hashlib, subprocess, sys, time

local = r"ghostlock-app\build\native\ghostlock"
h = hashlib.sha256(open(local, 'rb').read()).hexdigest()[:16]

def sh(cmd, timeout=600):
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

if not wait_device():
    print("device did not come back")
    sys.exit(1)
st = sh("cat /proc/sys/kernel/random/boot_id; cut -d' ' -f1 /proc/uptime")
print("device:", st.stdout.strip())

subprocess.run(["adb", "push", local, "/data/local/tmp/glkB"], capture_output=True)
script = r"""
cd /data/local/tmp
chmod 755 glkB
echo "HASH $(sha256sum glkB | cut -c1-16) local %s"
GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_CLEAN_POISON=1 timeout 150 ./glkB --load-prebuilt-profile ./profile.bin > tp4.log 2>&1
echo "rc=$? bytes=$(wc -c < tp4.log)"
echo "setup=$(grep -c 'route setup' tp4.log) done=$(grep -c 'route done' tp4.log) ok=$(grep -c 'route ok' tp4.log) fail=$(grep -c 'route failed' tp4.log)"
grep -E 'pass2|route setup|route done' tp4.log | tail -4
echo "BOOTAFTER $(cat /proc/sys/kernel/random/boot_id) UP $(cut -d' ' -f1 /proc/uptime)"
""" % h
r = sh(script)
print(r.stdout.strip() if r else "(shell dropped again: another panic)")
