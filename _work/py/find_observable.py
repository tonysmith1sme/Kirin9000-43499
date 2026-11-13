import json, os, re, struct, subprocess

img = r"BASE整理\boot_unpacked\BOOT\kernel_Image"
d = open(img, 'rb').read()
ks = json.load(open(r"_work\out\kallsyms.json"))
base = ks['relative_base']
byname = {}
for n, v in ks['syms'].items():
    off = v[0] - base
    if 0 <= off + 8 < len(d):
        byname.setdefault(n, off)

q = lambda o: struct.unpack("<Q", d[o:o + 8])[0]
u32 = lambda o: struct.unpack("<I", d[o:o + 4])[0]


def ok_target(off):
    """lock = off-8: wait_lock==0, rb_leftmost(+8)==0, owner(+0x10)==0"""
    if off < 8:
        return None
    return (u32(off - 8), q(off + 8), q(off + 0x10))


def ok_value(off):
    """R: +8 / +0x10 == 0 so the re-enqueue walk terminates"""
    return q(off + 8) == 0 and q(off + 0x10) == 0


out = subprocess.run(["adb", "shell",
                      "find /proc/sys -type f 2>/dev/null | head -400"],
                     capture_output=True, text=True).stdout.split()
print("readable sysctl candidates:", len(out))

hits = []
for path in out:
    leaf = path.rsplit('/', 1)[-1]
    cand = {leaf, leaf.replace('-', '_'), leaf.replace('.', '_')}
    for name in cand:
        if name in byname:
            off = byname[name]
            t = ok_target(off)
            if t is None:
                continue
            wl, lm, ow = t
            if wl == 0 and lm == 0 and ow == 0:
                hits.append((path, name, off, ok_value(off)))
            break

print("\nTARGET candidates (wait_lock/leftmost/owner all zero in the image):")
for path, name, off, vok in hits:
    print("  %-42s %-28s %#011x  R-window-ok=%s" % (path, name, off, vok))
if not hits:
    print("  none")
