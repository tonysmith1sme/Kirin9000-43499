import hashlib, subprocess, sys, time

local = r"ghostlock-app\build\native\ghostlock"
H = hashlib.sha256(open(local, 'rb').read()).hexdigest()[:16]

ARMS = [
    # positive control: clean zero-window anchor + poison  => erase runs -> fault
    ("PC zero+poison",  "GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_LOCK_ZERO=1 GLK_CLEAN_POISON=1"),
    # negative control: same anchor, benign value => must survive
    ("NC zero+clean",   "GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_LOCK_ZERO=1"),
    # candidate anchor under test
    ("CA cand+poison",  "GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_SWEEP_IDX=0 GLK_SWEEP=3ad8470 GLK_CLEAN_POISON=1"),
]
N = 5


def sh(cmd, timeout=400):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None


def wait_device(rounds=24):
    for _ in range(rounds):
        r = sh("true", 20)
        if r and r.returncode == 0:
            return True
        time.sleep(8)
    return False


results = {}
for name, env in ARMS:
    survived = died = broken = 0
    for i in range(N):
        if not wait_device():
            broken += 1
            print("%-16s run%d: device never came back" % (name, i + 1), flush=True)
            continue
        boot_before = (sh("cat /proc/sys/kernel/random/boot_id", 30) or type('x', (), {'stdout': ''})()).stdout.strip()
        subprocess.run(["adb", "push", local, "/data/local/tmp/glkZ"], capture_output=True)
        inner = ("cd /data/local/tmp; chmod 755 glkZ; "
                 "echo HASH $(sha256sum glkZ | cut -c1-16); "
                 "BOOTBEFORE=$(cat /proc/sys/kernel/random/boot_id); echo BB=$BOOTBEFORE; "
                 "%s timeout 150 ./glkZ --load-prebuilt-profile ./profile.bin > /dev/null 2>&1; "
                 "echo RC=$?; echo BA=$(cat /proc/sys/kernel/random/boot_id)" % env)
        r = sh(inner, 300)
        out = (r.stdout if r else "") or ""
        hh = [l for l in out.splitlines() if l.startswith("HASH")]
        bb = [l for l in out.splitlines() if l.startswith("BB=")]
        ba = [l for l in out.splitlines() if l.startswith("BA=")]
        if hh and H not in hh[0]:
            print("%-16s run%d: HASH MISMATCH" % (name, i + 1), flush=True)
            broken += 1
            continue
        if not bb or not ba:
            died += 1
            print("%-16s run%d: DIED (shell dropped)" % (name, i + 1), flush=True)
            continue
        if bb[0][3:] != ba[0][3:]:
            died += 1
            print("%-16s run%d: DIED (reboot)" % (name, i + 1), flush=True)
        else:
            survived += 1
            print("%-16s run%d: survived" % (name, i + 1), flush=True)
    results[name] = (survived, died, broken)
    print("--- %s: survived=%d died=%d broken=%d" % (name, survived, died, broken), flush=True)

print("\nFINAL")
for name, (s, d, b) in results.items():
    print("  %-16s survived=%d died=%d broken=%d" % (name, s, d, b))
