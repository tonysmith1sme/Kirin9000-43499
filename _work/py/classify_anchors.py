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
tables = {o: n for o, n in sym_off.items()
          if n.endswith(('_fops', '_ops', '_iops', '_aops', '_vm_ops'))}

q = lambda o: struct.unpack("<Q", d[o:o + 8])[0]
u32 = lambda o: struct.unpack("<I", d[o:o + 4])[0]

def enclosing(off):
    i = bisect.bisect_right(offs, off) - 1
    if i < 0:
        return '?', 0
    return sym_off[offs[i]], off - offs[i]

rows = []
for off in range(0x3000000, len(d) - 0x20, 8):
    v = q(off)
    if not (0xffffffc000000000 <= v < 0xffffffd000000000):
        continue
    tgt = v - 0xffffffc010000000
    if tgt not in tables:
        continue
    if u32(off - 8) != 0 or q(off + 8) != 0 or q(off + 0x10) != 0:
        continue
    host, delta = enclosing(off)
    rows.append((off, host, delta, tables[tgt]))

TRIG = ('bpf', 'nft', 'ethnl', 'sysfs', 'kobj', 'configfs', 'usb', 'gadget', 'trace',
        'debugfs', 'proc', 'seq', 'tty', 'net', 'sock', 'ashmem', 'binder', 'ion',
        'dma', 'fops', 'dev', 'misc', 'ext', 'laser', 'ipc', 'iomcu', 'igs')

print("total anchors:", len(rows))
scored = []
for off, host, delta, table in rows:
    score = sum(1 for k in TRIG if k in host.lower() or k in table.lower())
    scored.append((score, off, host, delta, table))
scored.sort(reverse=True)

with open(r"_work\dev\anchors.md", "w", encoding="utf-8") as f:
    f.write("# 109 ops-pointer anchors with an all-zero lock neighbourhood\n\n")
    f.write("| # | holder | +off | -> table | trigger guess |\n|---|---|---|---|---|\n")
    for i, (score, off, host, delta, table) in enumerate(scored, 1):
        guess = "high" if score >= 2 else ("mid" if score == 1 else "low")
        f.write("| %d | `%s` | +0x%x | `%s` | %s |\n" % (i, host, delta, table, guess))

for i, (score, off, host, delta, table) in enumerate(scored[:20], 1):
    print("%2d 0x%011x %-38s +0x%-4x -> %-32s score=%d"
          % (i, off, host, delta, table, score))
print("\nfull table -> _work/dev/anchors.md")
