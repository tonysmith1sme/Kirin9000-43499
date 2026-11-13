import json, struct

img = r"BASE整理\boot_unpacked\BOOT\kernel_Image"
d = open(img, 'rb').read()
ks = json.load(open(r"_work\out\kallsyms.json"))
base = ks['relative_base']

syms = {}
for n, v in ks['syms'].items():
    off = v[0] - base
    if 0 <= off < len(d):
        syms[off] = n

table_offs = set()
for off, n in syms.items():
    if n.endswith(('_fops', '_ops', '_iops', '_aops', '_vm_ops', '_misc_ops')):
        table_offs.add(off)

q = lambda o: struct.unpack("<Q", d[o:o + 8])[0]
u32 = lambda o: struct.unpack("<I", d[o:o + 4])[0]
slid = lambda v: v - 0xffffffc010000000 if 0xffffffc000000000 <= v < 0xffffffd000000000 else None

hits = []
for off in range(0x3000000, len(d) - 0x20, 8):
    v = q(off)
    tgt = slid(v)
    if tgt is None or tgt not in table_offs:
        continue
    if u32(off - 8) != 0:
        continue
    if q(off + 8) != 0 or q(off + 0x10) != 0:
        continue
    hits.append((off, syms.get(off, '?'), syms[tgt]))

print("pointer-to-table slots with a clean lock neighbourhood:", len(hits))
for off, holder, table in hits:
    print("  holder %#011x %-34s -> %s" % (off, holder, table))
