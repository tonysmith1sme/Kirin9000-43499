import hashlib, subprocess, sys, time

local = r"ghostlock-app\build\native\ghostlock"
h = hashlib.sha256(open(local, 'rb').read()).hexdigest()
print("local ", h)

def sh(cmd, timeout=120):
    return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)

for attempt in range(4):
    subprocess.run(["adb", "push", local, "/data/local/tmp/ghostlock.clean"], capture_output=True)
    sh("chmod 755 /data/local/tmp/ghostlock.clean")
    out = sh("sha256sum /data/local/tmp/ghostlock.clean || md5sum /data/local/tmp/ghostlock.clean").stdout.strip()
    print("device", out)
    if h in out:
        print("hash match on attempt", attempt + 1)
        sys.exit(0)
    time.sleep(1)

print("HASH MISMATCH after retries")
sys.exit(1)
