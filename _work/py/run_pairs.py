import hashlib, subprocess, sys, time

local = r"ghostlock-app\build\native\ghostlock"
h = hashlib.sha256(open(local, 'rb').read()).hexdigest()[:16]

PAIRS = [["3ad8420", "3ad8470"], ["3ad84b8", "3c3fa60"], ["3c41150", "3c77e58"]]

def sh(cmd, timeout=600):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None

def wait():
    for _ in range(20):
        r = sh("true", 20)
        if r and r.returncode == 0:
            return True
        time.sleep(10)
    return False

for pair in PAIRS:
    if not wait():
        print(pair, ": no device")
        continue
    subprocess.run(["adb", "push", local, "/data/local/tmp/glkQ"], capture_output=True)
    inner = ("cd /data/local/tmp; chmod 755 glkQ; "
             "echo HASH $(sha256sum glkQ | cut -c1-16) local %s; "
             "GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_CLEAN_POISON=1 GLK_SWEEP_IDX=0 GLK_SWEEP=%s "
             "timeout 150 ./glkQ --load-prebuilt-profile ./profile.bin 2>&1 | tail -6; "
             "echo AFTER $(cat /proc/sys/kernel/random/boot_id)" % (h, ",".join(pair)))
    r = sh(inner, 300)
    out = (r.stdout if r else "")
    status = "SURVIVED" if "AFTER" in out else "DIED (fault/panic in this pair)"
    print("%-22s %s" % ("+".join(pair), status))
