import hashlib, subprocess, sys, time

local = r"ghostlock-app\build\native\ghostlock"
H = hashlib.sha256(open(local, 'rb').read()).hexdigest()[:16]
env = sys.argv[1] if len(sys.argv) > 1 else "GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_OWNER_ZERO=1 GLK_ARM_CHILD=1"


def sh(cmd, timeout=400):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None


def wait_device(rounds=30):
    for _ in range(rounds):
        r = sh("true", 15)
        if r and r.returncode == 0:
            return True
        time.sleep(8)
    return False


def clean_reboot():
    subprocess.run(["adb", "reboot"], capture_output=True)
    time.sleep(18)
    return wait_device()


if not wait_device():
    print("no device")
    sys.exit(1)
subprocess.run(["adb", "push", local, "/data/local/tmp/glkC"], capture_output=True)
inner = ("cd /data/local/tmp; chmod 755 glkC; "
         "echo HASH $(sha256sum glkC | cut -c1-16); "
         "BB=$(cat /proc/sys/kernel/random/boot_id); echo BB=$BB; "
         "%s timeout 150 ./glkC --load-prebuilt-profile ./profile.bin > /dev/null 2>&1; "
         "echo BA=$(cat /proc/sys/kernel/random/boot_id)" % env)
r = sh(inner, 300)
out = (r.stdout if r else "") or ""
hh = [l for l in out.splitlines() if l.startswith("HASH")]
bb = [l for l in out.splitlines() if l.startswith("BB=")]
ba = [l for l in out.splitlines() if l.startswith("BA=")]
merged = bool(hh and H in hh[0])
survived = bool(merged and bb and ba and bb[0][3:] == ba[0][3:])
print("env=%s" % env)
print("-> %s" % ("SURVIVED" if survived else ("DIED" if merged else "hash-mismatch")))
if not survived:
    clean_reboot()
