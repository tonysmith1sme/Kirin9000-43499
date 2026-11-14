"""Sigreturn offset sweep with host-side detection.

The device reboots on a miss, which kills the adb shell, so the result is derived
on the host: capture boot_id before, run the probe, then (after the device is
reachable again) compare boot_id.  A surviving run returns normally and keeps the
same boot_id.
"""
import hashlib
import subprocess
import sys
import time

LOCAL = r"ghostlock-app\build\native\ghostlock"
H = hashlib.sha256(open(LOCAL, 'rb').read()).hexdigest()[:16]


def sh(cmd, timeout=200):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None


def wait_device(rounds=45):
    for _ in range(rounds):
        r = sh("getprop sys.boot_completed", 12)
        if r and (r.stdout or "").strip() == "1":
            return True
        time.sleep(6)
    return False


def boot_id():
    r = sh("cat /proc/sys/kernel/random/boot_id", 30)
    return (r.stdout or "").strip() if r else ""


def push_verify():
    for _ in range(5):
        subprocess.run(["adb", "push", LOCAL, "/data/local/tmp/glkZ"], capture_output=True)
        r = sh("sha256sum /data/local/tmp/glkZ | cut -c1-16", 40)
        if r and H in (r.stdout or ""):
            return True
        time.sleep(1)
    return False


def probe(at):
    env = "GLK_NO_STAMP=1 GLK_SIGRETURN=1 GLK_SIGRETURN_AT=%d" % at
    cmd = ("cd /data/local/tmp; chmod 755 glkZ; "
           "%s timeout 100 ./glkZ --load-prebuilt-profile ./profile.bin" % env)
    r = sh(cmd, 150)
    normal = bool(r and r.returncode == 0)
    return normal


def main():
    indices = [int(x) for x in sys.argv[1:]] or [0, 2, 4, 6]
    hits = []
    for at in indices:
        if not wait_device():
            print("device unavailable, stop")
            break
        if not push_verify():
            print("push verify failed at=%d" % at)
            continue
        bb = boot_id()
        started = time.time()
        normal = probe(at)
        time.sleep(6)
        if not wait_device():
            print("at=%-3d -> DIED (no device)" % at, flush=True)
            continue
        ba = boot_id()
        if normal and bb and ba and bb == ba:
            print("at=%-3d -> SURVIVED  (%.0fs)" % (at, time.time() - started), flush=True)
            hits.append(at)
        else:
            print("at=%-3d -> DIED      (%.0fs)" % (at, time.time() - started), flush=True)
    print("hits:", hits)
    return 0


if __name__ == "__main__":
    sys.exit(main())
