import subprocess, time, sys

def sh(c, t=200):
    try:
        return subprocess.run(["adb", "shell", c], capture_output=True, text=True, timeout=t)
    except subprocess.TimeoutExpired:
        return None

for _ in range(15):
    r = sh("true", 20)
    if r and r.returncode == 0:
        break
    time.sleep(10)

b = sh("cat /proc/sys/kernel/random/boot_id")
print("boot:", b.stdout.strip() if b else "?")

tag = sys.argv[1] if len(sys.argv) > 1 else "c7"
cmd = ("echo -n setups=; grep -c 'route setup' /data/local/tmp/one_%s.log; "
       "echo -n preselect=; grep -c 'pselect pre-select' /data/local/tmp/one_%s.log; "
       "tail -2 /data/local/tmp/one_%s.log" % (tag, tag, tag))
r = sh(cmd)
print(r.stdout.strip() if r else "?")
