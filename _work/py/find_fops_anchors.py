import json, struct, bisect

img = r"BASE整理\boot_unpacked\BOOT\kernel_Image"
d = open(img, 'rb').read()
ks = json.load(open(r"_work\out\kallsyms.json"))
base = ks['relative_base']

sym_off = {}
for n, v in ks['syms'].items():
    off = v[0] - base
    if 0 <= off < len(d):
        sym_off[off] = n
offs = sorted(sym_off)

q = lambda o: struct.unpack("<Q", d[o:o + 8])[0]
u32 = lambda o: struct.unpack("<I", d[o:o + 4])[0]

def enclosing(off):
    i = bisect.bisect_right(offs, off) - 1
    return (sym_off[offs[i]], off - offs[i]) if i >= 0 else ('?', 0)

rows = []
for off in range(0x3000000, len(d) - 0x20, 8):
    v = q(off)
    if not (0xffffffc000000000 <= v < 0xffffffd000000000):
        continue
    tgt = v - 0xffffffc010000000
    name = sym_off.get(tgt)
    if name is None or not name.endswith('_fops'):
        continue
    if u32(off - 8) != 0 or q(off + 8) != 0 or q(off + 0x10) != 0:
        continue
    host, delta = enclosing(off)
    rows.append((off, host, delta, name))

print("file_operations-pointer anchors with a clean lock neighbourhood:", len(rows))
for off, host, delta, name in rows:
    print("  0x%011x  %-36s +0x%-4x -> %s" % (off, host, delta, name))
