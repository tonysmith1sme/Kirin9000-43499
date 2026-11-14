"""Run one sigreturn bisect step and classify the pstore outcome."""
import hashlib
import subprocess
import sys
import time

LOCAL = r"ghostlock-app\build\native\ghostlock"
H = hashlib.sha256(open(LOCAL, 'rb').read()).hexdigest()[:16]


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


PSTORE = "/sys/fs/pstore/console-ramoops-0"


def classify():
    """Read the first oops signature of the *previous* boot."""
    r = sh("grep -n 'Unable to handle' %s | head -2" % PSTORE, 90)
    first = (r.stdout or "").strip().splitlines() if r else []
    r2 = sh("grep -c 'soft lockup' %s" % PSTORE, 90)
    lockups = (r2.stdout or "0").strip() if r2 else "0"
    r3 = sh("grep -n 'pc : ' %s | head -3" % PSTORE, 90)
    pcs = (r3.stdout or "").strip().splitlines() if r3 else []
    addr = ""
    if first:
        line = first[0]
        if "0000000000000000" in line:
            addr = "NULL0"
        elif "0000000000000008" in line:
            addr = "NULL8"
        else:
            addr = "OTHER"
    else:
        addr = "none"
    return {"addr": addr, "lockups": lockups, "first": first[:1], "pcs": pcs[:2]}


def main():
    rng = sys.argv[1] if len(sys.argv) > 1 else "0:32"
    env = ("GLK_NO_STAMP=1 GLK_SIGRETURN=1 GLK_SIGRETURN_FILL_RANGE=%s" % rng)
    if not wait_device():
        print("no device")
        return 1
    subprocess.run(["adb", "push", LOCAL, "/data/local/tmp/glkB"], capture_output=True)
    inner = ("cd /data/local/tmp; chmod 755 glkB; "
             "echo HASH $(sha256sum glkB | cut -c1-16); "
             "BB=$(cat /proc/sys/kernel/random/boot_id); echo BB=$BB; "
             "%s timeout 150 ./glkB --load-prebuilt-profile ./profile.bin > /dev/null 2>&1; "
             "echo BA=$(cat /proc/sys/kernel/random/boot_id)" % env)
    r = sh(inner, 300)
    out = (r.stdout if r else "") or ""
    merged = any(l.startswith("HASH") and H in l for l in out.splitlines())
    bb = [l for l in out.splitlines() if l.startswith("BB=")]
    ba = [l for l in out.splitlines() if l.startswith("BA=")]
    survived = bool(merged and bb and ba and bb[0][3:] == ba[0][3:])
    print("range=%s -> %s" % (rng, "SURVIVED" if survived else ("DIED" if merged else "hash-mismatch")))
    if not merged:
        return 2
    if not survived:
        # device rebooting: wait for it, then classify the fresh pstore
        time.sleep(20)
        wait_device()
        info = classify()
        print("   addr=%s lockups=%s pc=%s" % (info["addr"], info["lockups"],
                                               " | ".join(p.strip()[:60] for p in info["pcs"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
