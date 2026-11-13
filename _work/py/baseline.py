import hashlib, subprocess, time

local = r"ghostlock-app\build\native\ghostlock"
H = hashlib.sha256(open(local, 'rb').read()).hexdigest()[:16]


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


survived = died = 0
for i in range(3):
    if not wait_device():
        print("run%d: no device" % (i + 1), flush=True)
        died += 1
        continue
    mem = sh("grep MemFree /proc/meminfo", 30)
    subprocess.run(["adb", "push", local, "/data/local/tmp/glkB"], capture_output=True)
    inner = ("cd /data/local/tmp; chmod 755 glkB; "
             "echo HASH $(sha256sum glkB | cut -c1-16); "
             "BB=$(cat /proc/sys/kernel/random/boot_id); echo BB=$BB; "
             "GLK_NO_STAMP=1 timeout 150 ./glkB --load-prebuilt-profile ./profile.bin > /dev/null 2>&1; "
             "echo BA=$(cat /proc/sys/kernel/random/boot_id)")
    r = sh(inner, 300)
    out = (r.stdout if r else "") or ""
    bb = [l for l in out.splitlines() if l.startswith("BB=")]
    ba = [l for l in out.splitlines() if l.startswith("BA=")]
    tag = "survived" if bb and ba and bb[0][3:] == ba[0][3:] else "DIED"
    if tag == "survived":
        survived += 1
    else:
        died += 1
    print("nostamp run%d: %s   (%s)" % (i + 1, tag, (mem.stdout.strip() if mem else "")), flush=True)

print("\nAMBIENT BASELINE (GLK_NO_STAMP): survived=%d died=%d" % (survived, died))
