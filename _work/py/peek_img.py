import sys, struct

img = r"E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\kernel_Image"
data = open(img, 'rb').read()
base = 0xffffffc010000000
targets = {
    "selinux_state": 0x3ebb068,
    "boot_id":       0x3eeac44,
    "panic_on_oops": 0x36fd318,
    "kptr_restrict": 0x36e3bc8,
    "modprobe_path": 0x36d0388,
    "init_cred":     0x37048d0,
}
print("image size", hex(len(data)))
for name, off in targets.items():
    if off + 24 > len(data):
        print(name, "out of range")
        continue
    b = data[off:off + 24]
    print("%-14s off=%#011x  %s" % (name, off, " ".join("%016x" % v for v in struct.unpack("<QQQ", b))))
