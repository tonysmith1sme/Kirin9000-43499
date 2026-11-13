import json, struct

img = r"E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\kernel_Image"
d = open(img, 'rb').read()
ks = json.load(open(r"E:\Kirin9000-43499\_work\out\kallsyms.json"))
base = ks['relative_base']
syms = {}
for n, v in ks['syms'].items():
    off = v[0] - base
    if 0 <= off < len(d):
        syms.setdefault(off, n)

def q(off):
    return struct.unpack("<Q", d[off:off+8])[0]

# readable-through-/proc candidates we know exist on this device
names = [n for n in ks['syms'] if any(k in n.lower() for k in
         ('kptr_restrict', 'panic_on_oops', 'dmesg_restrict', 'randomize_va_space',
          'perf_event_paranoid', 'unprivileged_bpf', 'modules_disabled', 'sysrq'))]

print("candidates and their neighbourhood (image values):")
for off, n in sorted(syms.items()):
    if n not in names:
        continue
    wl = struct.unpack("<I", d[off-8:off-4])[0]
    leftmost = q(off + 8)
    owner = q(off + 0x10)
    ok = (wl == 0 and leftmost == 0 and owner == 0)
    print("  %-28s %#011x  wait_lock=%#x leftmost=%#x owner=%#x  %s"
          % (n, off, wl, leftmost, owner, "OK" if ok else "-"))

print("\nany all-zero 0x20 window that is also a named symbol start:")
cnt = 0
for off in range(0x3000000, len(d) - 0x20, 8):
    if q(off - 8) != 0:
        continue
    if q(off + 8) or q(off + 0x10):
        continue
    if off in syms:
        print("  %#011x %s" % (off, syms[off]))
        cnt += 1
        if cnt > 25:
            break
