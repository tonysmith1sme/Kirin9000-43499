import subprocess, time, sys

def sh(cmd, timeout=200):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None

def wait(rounds=24):
    for _ in range(rounds):
        r = sh("true", 20)
        if r and r.returncode == 0:
            return True
        time.sleep(8)
    return False

if not wait():
    print("no device")
    sys.exit(1)

print(sh("cat /proc/sys/kernel/random/boot_id; cut -d' ' -f1 /proc/uptime").stdout.strip())
print("files:", sh("ls /data/local/tmp | wc -l").stdout.strip())
print("xattr junk:", sh("ls -a /data/local/tmp | grep -c '^.xa'").stdout.strip())
print(sh("cd /data/local/tmp; rm -f .xa*; ls | wc -l; df /data | tail -1").stdout.strip())
