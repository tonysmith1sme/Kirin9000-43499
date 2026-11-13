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

table_offs = {o: n for o, n in sym_off.items()
              if n.endswith(('_fops', '_ops', '_iops', '_aops', '_vm_ops'))}

q = lambda o: struct.unpack("<Q", d[o:o + 8])[0]
u32 = lambda o: struct.unpack("<I", d[o:o + 4])[0]

def nearest(off):
    i = bisect.bisect_right(offs, off) - 1
    return sym_off[offs[i]] if i >= 0 else '?'

KEYS = ('ashmem', 'binder', 'ion', 'dmabuf', 'dma_buf', 'timerfd', 'eventfd',
        'epoll', 'pipe', 'tty', 'misc', 'sysfs', 'proc', 'dev', 'anon', 'shmem',
        'memfd', 'bpf', 'seq')

rows = []
for off in range(0x3000000, len(d) - 0x20, 8):
    v = q(off)
    if not (0xffffffc000000000 <= v < 0xffffffd000000000):
        continue
    tgt = v - 0xffffffc010000000
    if tgt not in table_offs:
        continue
    if u32(off - 8) != 0 or q(off + 8) != 0 or q(off + 0x10) != 0:
        continue
    host = nearest(off)
    if any(k in host.lower() for k in KEYS):
        rows.append((off, host, table_offs[tgt]))

print("triggerable-looking holders:", len(rows))
for off, host, table in rows:
    print("  %#011x  %-38s -> %s" % (off, host, table))
