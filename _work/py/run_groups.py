import hashlib, subprocess, sys, time

local = r"ghostlock-app\build\native\ghostlock"
h = hashlib.sha256(open(local, 'rb').read()).hexdigest()[:16]

GROUPS = [
    ["36f6aa8", "30581e8", "3056498", "30565c0", "30568b8", "30d9ac8"],
    ["3ad8420", "3ad8470", "3ad84b8", "3c3fa60", "3c41150", "3c77e58"],
    ["3c78590", "32608e0", "305bf98"],
]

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

for gi, group in enumerate(GROUPS):
    if not wait():
        print("group", gi, ": device did not come back")
        continue
    sweep = ",".join(group)
    subprocess.run(["adb", "push", local, "/data/local/tmp/glkG"], capture_output=True)
    inner = ("cd /data/local/tmp; chmod 755 glkG; "
             "echo HASH $(sha256sum glkG | cut -c1-16) local %s; "
             "echo BOOT $(cat /proc/sys/kernel/random/boot_id); "
             "GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_CLEAN_POISON=1 GLK_SWEEP_IDX=0 GLK_SWEEP=%s "
             "timeout 200 ./glkG --load-prebuilt-profile ./profile.bin 2>&1 | tail -8; "
             "echo AFTER $(cat /proc/sys/kernel/random/boot_id)" % (h, sweep))
    r = sh(inner, 400)
    print("=== group", gi, group)
    out = r.stdout if r else ""
    if not out:
        print("   shell dropped => a candidate in this group faulted or panicked")
    else:
        tail = [l for l in out.splitlines() if ('route done' in l or 'uid' in l or 'AFTER' in l or 'HASH' in l)]
        print("   " + "\n   ".join(tail[-4:]))
