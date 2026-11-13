import hashlib, subprocess, sys, time

local = r"ghostlock-app\build\native\ghostlock"
h = hashlib.sha256(open(local, 'rb').read()).hexdigest()[:16]
cand = sys.argv[1]
poison = sys.argv[2] == "poison"

def sh(cmd, timeout=600):
    try:
        return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None

for _ in range(20):
    r = sh("true", 20)
    if r and r.returncode == 0:
        break
    time.sleep(10)

subprocess.run(["adb", "push", local, "/data/local/tmp/glkD"], capture_output=True)
env = "GLK_CLEAN=1 GLK_TWO_PASS=1 GLK_SWEEP_IDX=0 GLK_SWEEP=%s" % cand
if poison:
    env += " GLK_CLEAN_POISON=1"
inner = ("cd /data/local/tmp; chmod 755 glkD; "
         "echo HASH $(sha256sum glkD | cut -c1-16) local %s; "
         "%s timeout 120 ./glkD --load-prebuilt-profile ./profile.bin 2>&1 | tail -5; "
         "echo AFTER $(cat /proc/sys/kernel/random/boot_id)" % (h, env))
r = sh(inner, 260)
out = (r.stdout if r else "")
print("candidate %s  poison=%s  => %s" % (cand, poison,
      "SURVIVED" if "AFTER" in out else "DIED"))
if out and "SURVIVED" not in out and out.strip():
    print(out[-800:])
