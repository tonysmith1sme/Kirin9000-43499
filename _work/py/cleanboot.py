import subprocess, time, sys

def sh(cmd, timeout=200):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None

print("rebooting cleanly...")
subprocess.run(["adb", "reboot"], capture_output=True)
time.sleep(20)

for i in range(40):
    r = sh("true", 15)
    if r and r.returncode == 0:
        b = sh("cat /proc/sys/kernel/random/boot_id; cut -d' ' -f1 /proc/uptime; getprop sys.boot.reason")
        print("device up after ~%ds:" % (20 + i * 8), (b.stdout.strip() if b else "?"))
        break
    time.sleep(8)
else:
    print("device did not come back")
    sys.exit(1)

# environment control: the untouched 2026-10-31 binary
r = sh("sh /data/local/tmp/oldbin.sh", 300)
print("old binary:", (r.stdout.strip() if r else "shell dropped again"))
