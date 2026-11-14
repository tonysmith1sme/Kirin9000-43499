"""One bisect step with a freshness check: the route prints 'sigreturn fill range
lo:hi' into the kernel log, so finding that line in pstore proves the log belongs
to the run we just did."""
import hashlib
import subprocess
import sys
import time

LOCAL = r"ghostlock-app\build\native\ghostlock"
H = hashlib.sha256(open(LOCAL, 'rb').read()).hexdigest()[:16]
PSTORE = "/sys/fs/pstore/console-ramoops-0"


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


def push_verify():
    for _ in range(4):
        subprocess.run(["adb", "push", LOCAL, "/data/local/tmp/glkB"], capture_output=True)
        r = sh("sha256sum /data/local/tmp/glkB | cut -c1-16", 60)
        if r and H in (r.stdout or ""):
            return True
        time.sleep(1)
    return False


def run(rng):
    env = "GLK_NO_STAMP=1 GLK_SIGRETURN=1 GLK_SIGRETURN_FILL_RANGE=%s" % rng
    inner = ("cd /data/local/tmp; chmod 755 glkB; "
             "BB=$(cat /proc/sys/kernel/random/boot_id); echo BB=$BB; "
             "%s timeout 150 ./glkB --load-prebuilt-profile ./profile.bin > /dev/null 2>&1; "
             "echo BA=$(cat /proc/sys/kernel/random/boot_id)" % env)
    r = sh(inner, 300)
    out = (r.stdout if r else "") or ""
    bb = [l for l in out.splitlines() if l.startswith("BB=")]
    ba = [l for l in out.splitlines() if l.startswith("BA=")]
    return bool(bb and ba and bb[0][3:] == ba[0][3:])


def report(rng):
    r = sh("grep -c 'sigreturn fill range %s' %s" % (rng, PSTORE), 90)
    fresh = (r.stdout or "0").strip() if r else "0"
    r = sh("grep -n 'Unable to handle' %s | head -1" % PSTORE, 90)
    line = (r.stdout or "").strip() if r else ""
    kind = "none"
    if "0000000000000000" in line:
        kind = "NULL0(lock zero)"
    elif "0000000000000008" in line:
        kind = "NULL8"
    elif line:
        kind = "OTHER:" + line.split("at virtual address")[-1].strip()[:20]
    r = sh("grep -c 'soft lockup' %s" % PSTORE, 90)
    lk = (r.stdout or "?").strip() if r else "?"
    print("   fresh=%s addr=%s lockups=%s" % (fresh, kind, lk))


def main():
    rng = sys.argv[1]
    if not wait_device():
        print("no device")
        return 1
    if not push_verify():
        print("push verify failed")
        return 2
    survived = run(rng)
    print("range=%s -> %s" % (rng, "SURVIVED" if survived else "DIED"))
    if not survived:
        time.sleep(20)
        wait_device()
        report(rng)
    return 0


if __name__ == "__main__":
    sys.exit(main())
