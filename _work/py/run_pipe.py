import hashlib, subprocess, sys, time

local = r"ghostlock-app\build\native\ghostlock"
h = hashlib.sha256(open(local, 'rb').read()).hexdigest()[:16]
cand = sys.argv[1]

def sh(cmd, timeout=600):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None

for _ in range(15):
    r = sh("true", 20)
    if r and r.returncode == 0:
        break
    time.sleep(10)

subprocess.run(["adb", "push", local, "/data/local/tmp/glkP"], capture_output=True)
inner = ("cd /data/local/tmp; chmod 755 glkP; "
         "echo HASH $(sha256sum glkP | cut -c1-16) local %s; "
         "echo BOOT $(cat /proc/sys/kernel/random/boot_id) UP $(cut -d' ' -f1 /proc/uptime); "
         "GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_CLEAN_POISON=1 GLK_SWEEP_IDX=0 GLK_SWEEP=%s "
         "timeout 200 ./glkP --load-prebuilt-profile ./profile.bin 2>&1 | tail -60; "
         "echo AFTER $(cat /proc/sys/kernel/random/boot_id)" % (h, cand))
r = sh(inner, 400)
out = r.stdout if r else ""
print("candidate", cand)
print(out[-4000:] if out else "(shell dropped before any output)")
