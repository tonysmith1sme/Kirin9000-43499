import hashlib, subprocess, time

local = r"ghostlock-app\build\native\ghostlock"
H = hashlib.sha256(open(local, 'rb').read()).hexdigest()[:16]

SEQUENCE = [
    ("1 no-stamp",        "GLK_NO_STAMP=1", 2, "survive"),
    ("2 clean write",     "GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_LOCK_ZERO=1 GLK_CLEAN_ZEROVAL=1", 3, "survive"),
    ("3 poison landing",  "GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_LOCK_ZERO=1 GLK_CLEAN_POISON=1", 2, "die"),
]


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


for name, env, runs, expect in SEQUENCE:
    hits = 0
    for i in range(runs):
        if not wait_device():
            print("%-18s run%d: no device" % (name, i + 1), flush=True)
            continue
        subprocess.run(["adb", "push", local, "/data/local/tmp/glkH"], capture_output=True)
        inner = ("cd /data/local/tmp; chmod 755 glkH; "
                 "echo HASH $(sha256sum glkH | cut -c1-16); "
                 "BB=$(cat /proc/sys/kernel/random/boot_id); echo BB=$BB; "
                 "%s timeout 150 ./glkH --load-prebuilt-profile ./profile.bin > /dev/null 2>&1; "
                 "echo BA=$(cat /proc/sys/kernel/random/boot_id)" % env)
        r = sh(inner, 300)
        out = (r.stdout if r else "") or ""
        hh = [l for l in out.splitlines() if l.startswith("HASH")]
        bb = [l for l in out.splitlines() if l.startswith("BB=")]
        ba = [l for l in out.splitlines() if l.startswith("BA=")]
        survived = bool(hh and H in hh[0] and bb and ba and bb[0][3:] == ba[0][3:])
        got = "survive" if survived else "die"
        if got == expect:
            hits += 1
        print("%-18s run%d: %s (expected %s)" % (name, i + 1, got, expect), flush=True)
        if not survived:
            clean_reboot()
    print("--- %-18s matches expectation %d/%d" % (name, hits, runs), flush=True)
