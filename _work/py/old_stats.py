import subprocess, time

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

survived = died = 0
for i in range(3):
    if not wait_device():
        died += 1
        print("old run%d: no device" % (i + 1), flush=True)
        continue
    inner = ("cd /data/local/tmp; chmod 755 ghostlock.b6; "
             "BB=$(cat /proc/sys/kernel/random/boot_id); echo BB=$BB; "
             "timeout 150 ./ghostlock.b6 --load-prebuilt-profile ./profile.bin > /dev/null 2>&1; "
             "echo BA=$(cat /proc/sys/kernel/random/boot_id)")
    r = sh(inner, 300)
    out = (r.stdout if r else "") or ""
    bb = [l for l in out.splitlines() if l.startswith("BB=")]
    ba = [l for l in out.splitlines() if l.startswith("BA=")]
    if bb and ba and bb[0][3:] == ba[0][3:]:
        survived += 1
        print("old run%d: survived" % (i + 1), flush=True)
    else:
        died += 1
        print("old run%d: DIED -> clean reboot" % (i + 1), flush=True)
        clean_reboot()

print("\nOLD BINARY: survived=%d died=%d" % (survived, died))
