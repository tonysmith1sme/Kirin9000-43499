import subprocess, time

def sh(cmd, timeout=300):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None

for _ in range(18):
    r = sh("true", 20)
    if r and r.returncode == 0:
        break
    time.sleep(10)

st = sh("cat /proc/sys/kernel/random/boot_id; cut -d' ' -f1 /proc/uptime")
print("device:", st.stdout.strip() if st else "?")

CANDIDATES = ["36f6aa8", "30581e8", "3056498", "30565c0", "30568b8", "30d9ac8",
              "3ad8420", "3ad8470", "3ad84b8", "3c3fa60", "3c41150", "3c77e58",
              "3c78590", "32608e0", "305bf98"]

for name in ("sweep2.log", "sweep3.log"):
    r = sh("echo -n '%s setups=' %s; grep -c 'route setup' /data/local/tmp/%s; "
           "echo -n '  preselect=' ; grep -c 'pselect pre-select' /data/local/tmp/%s; "
           "echo -n '  last='; tail -1 /data/local/tmp/%s" % (name, name, name, name, name))
    out = r.stdout.strip() if r else "?"
    print(out)
