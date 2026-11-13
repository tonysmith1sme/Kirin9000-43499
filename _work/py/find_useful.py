import json, struct

img = r"BASE整理\boot_unpacked\BOOT\kernel_Image"
d = open(img, 'rb').read()
ks = json.load(open(r"_work\out\kallsyms.json"))
base = ks['relative_base']
syms = []
for n, v in ks['syms'].items():
    off = v[0] - base
    if 0 <= off < len(d):
        syms.append((off, n))
syms.sort()
byoff = dict(syms)

q = lambda o: struct.unpack("<Q", d[o:o + 8])[0]
u32 = lambda o: struct.unpack("<I", d[o:o + 4])[0]

INTERESTING = ('fops', 'ops', 'hook', 'cred', 'selinux', 'modprobe', 'core_pattern',
               'security', 'cap', 'auth', 'avc', 'enforce', 'panic', 'kptr')

hits = []
for off in range(0x3000000, len(d) - 0x20, 8):
    if off not in byoff:
        continue
    name = byoff[off]
    low = name.lower()
    if not any(k in low for k in INTERESTING):
        continue
    if u32(off - 8) != 0:          # lock->wait_lock
        continue
    if q(off + 8) != 0:            # lock->waiters.rb_leftmost
        continue
    if q(off + 0x10) != 0:         # lock->owner
        continue
    hits.append((off, name, q(off)))

print("candidates (name-matched, zero lock neighbourhood in the image):", len(hits))
for off, name, val in hits[:40]:
    print("  %#011x %-40s current=%#x" % (off, name, val))
