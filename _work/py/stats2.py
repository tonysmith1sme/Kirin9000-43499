import hashlib, subprocess, time, sys

local = r"ghostlock-app\build\native\ghostlock"
H = hashlib.sha256(open(local, 'rb').read()).hexdigest()[:16]

ARMS = [
    ("AMBIENT nostamp", "GLK_NO_STAMP=1"),
    ("WRITE zero+zeroval", "GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_LOCK_ZERO=1 GLK_CLEAN_ZEROVAL=1"),
]
N = 3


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


for name, env in ARMS:
    survived = died = 0
    for i in range(N):
        if not wait_device():
            print("%-22s run%d: no device" % (name, i + 1), flush=True)
            died += 1
            continue
        subprocess.run(["adb", "push", local, "/data/local/tmp/glkR"], capture_output=True)
        inner = ("cd /data/local/tmp; chmod 755 glkR; "
                 "echo HASH $(sha256sum glkR | cut -c1-16); "
                 "BB=$(cat /proc/sys/kernel/random/boot_id); echo BB=$BB; "
                 "%s timeout 150 ./glkR --load-prebuilt-profile ./profile.bin > /dev/null 2>&1; "
                 "echo BA=$(cat /proc/sys/kernel/random/boot_id)" % env)
        r = sh(inner, 300)
        out = (r.stdout if r else "") or ""
        hh = [l for l in out.splitlines() if l.startswith("HASH")]
        bb = [l for l in out.splitlines() if l.startswith("BB=")]
        ba = [l for l in out.splitlines() if l.startswith("BA=")]
        ok = bool(hh and H in hh[0] and bb and ba and bb[0][3:] == ba[0][3:])
        if ok:
            survived += 1
            print("%-22s run%d: survived" % (name, i + 1), flush=True)
        else:
            died += 1
            print("%-22s run%d: DIED -> clean reboot" % (name, i + 1), flush=True)
            if not clean_reboot():
                print("   clean reboot failed", flush=True)

print("\nSUMMARY  %s: survived=%d died=%d" % (name, survived, died))
