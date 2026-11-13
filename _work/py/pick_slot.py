import sys, struct

img = r"E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\kernel_Image"
d = open(img, 'rb').read()

def q(off):
    return struct.unpack("<Q", d[off:off+8])[0]

T = 0x36e3bc8          # kptr_restrict
print("T = kptr_restrict @ %#x" % T)
for name, off in (("T-0x20", T-0x20), ("T-0x10", T-0x10), ("T-8", T-8), ("T", T),
                  ("T+8", T+8), ("T+0x10", T+0x10), ("T+0x18", T+0x18)):
    print("  %-7s off=%#011x  %#018x" % (name, off, q(off)))

print("\ncandidate scratch R regions (all-zero 0x28 window):")
found = 0
for base in range(T - 0x800, T + 0x800, 8):
    if base < 0:
        continue
    if all(q(base + i) == 0 for i in range(0, 0x28, 8)):
        print("  R=%#011x  (T%+d)" % (base, base - T))
        found += 1
        if found >= 8:
            break
