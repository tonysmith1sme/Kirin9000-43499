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

KEYS = ('hwlog', 'hw_bfm', 'hwbfg', 'hwnv', 'dptc', 'hwdps', 'hwbt', 'gnss', 'hwfm', 'hwir')

print("all _fops-pointer slots (no neighbourhood filter) for openable-looking drivers:\n")
for off in range(0x3000000, len(d) - 0x20, 8):
    v = q(off)
    if not (0xffffffc000000000 <= v < 0xffffffd000000000):
        continue
    tgt = v - 0xffffffc010000000
    name = sym_off.get(tgt)
    if name is None or not name.endswith('_fops'):
        continue
    host, delta = enclosing(off)
    if not any(k in host.lower() or k in name.lower() for k in KEYS):
        continue
    wl = u32(off - 8)
    lm = q(off + 8)
    ow = q(off + 0x10)
    ok = (wl == 0 and lm == 0 and ow == 0)
    print("  holder %-38s +0x%-4x -> %-28s wait_lock=%#x leftmost=%#x owner=%#x %s"
          % (host, delta, name, wl, lm, ow, "CLEAN" if ok else ""))
