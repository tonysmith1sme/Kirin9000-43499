import subprocess

img = r"BASE整理\boot_unpacked\BOOT\kernel_Image"
d = open(img, 'rb').read()
fn = 0x1a2c60                      # rt_mutex_adjust_prio_chain image offset
off = fn + 0x1f8                   # faulting pc
start = off - 0x20
code = d[start:off + 0x20]

mc = r"_work\android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-mc.exe"
hexbytes = " ".join("0x%02x" % b for b in code)
r = subprocess.run([mc, "-triple=aarch64", "-disassemble"], input=hexbytes,
                   capture_output=True, text=True)
lines = [l for l in r.stdout.splitlines() if l.strip()]
for i, l in enumerate(lines):
    addr = start + (i // 1) * 4
    mark = "  <== FAULT" if addr == off else ""
    print("0x%06x  %s%s" % (addr, l.strip(), mark))
if r.returncode != 0:
    print("llvm-mc failed:", r.stderr[:400])
