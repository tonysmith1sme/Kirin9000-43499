import hashlib, subprocess, time

local = r"ghostlock-app\build\native\ghostlock"
H = hashlib.sha256(open(local, 'rb').read()).hexdigest()[:16]

ANCHORS = [
    ("36f6aa8", "cpuregs_kobj_type.sysfs_ops"),
    ("3ad8420", "extensions_type.ct_group_ops"),
    ("3ad8470", "extensions_name_type.ct_group_ops"),
    ("3ad84b8", "extension_details_type.ct_item_ops"),
    ("30d9ac8", "functions_type"),
    ("3c3fa60", "ipc_mdev_driver.pm"),
    ("3c41150", "chip_usb_misc_ctrl_driver.pm"),
    ("30581e8", "bpf_map_seq_info"),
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


good, bad = [], []
for off, label in ANCHORS:
    if not wait_device():
        print("%-34s no device" % label, flush=True)
        bad.append((off, label, "no-device"))
        continue
    subprocess.run(["adb", "push", local, "/data/local/tmp/glkA"], capture_output=True)
    env = ("GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_CLEAN_ZEROVAL=1 "
           "GLK_SWEEP_IDX=0 GLK_SWEEP=%s" % off)
    inner = ("cd /data/local/tmp; chmod 755 glkA; "
             "echo HASH $(sha256sum glkA | cut -c1-16); "
             "BB=$(cat /proc/sys/kernel/random/boot_id); echo BB=$BB; "
             "%s timeout 150 ./glkA --load-prebuilt-profile ./profile.bin > /dev/null 2>&1; "
             "echo BA=$(cat /proc/sys/kernel/random/boot_id)" % env)
    r = sh(inner, 300)
    out = (r.stdout if r else "") or ""
    hh = [l for l in out.splitlines() if l.startswith("HASH")]
    bb = [l for l in out.splitlines() if l.startswith("BB=")]
    ba = [l for l in out.splitlines() if l.startswith("BA=")]
    merged = bool(hh and H in hh[0])
    survived = bool(merged and bb and ba and bb[0][3:] == ba[0][3:])
    if survived:
        good.append((off, label))
        print("%-34s (%s) SURVIVED  <= usable anchor" % (label, off), flush=True)
    else:
        reason = "hash-mismatch" if not merged else "reboot"
        bad.append((off, label, reason))
        print("%-34s (%s) died (%s)" % (label, off, reason), flush=True)
        clean_reboot()

print("\n=== usable anchors: %d" % len(good))
for off, label in good:
    print("   %s  %s" % (off, label))
print("=== rejected: %d" % len(bad))
for off, label, why in bad:
    print("   %s  %-34s %s" % (off, label, why))
