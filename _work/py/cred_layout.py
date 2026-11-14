"""Dump init_cred from the raw Image and locate the cred fields that hold
image-resident pointers (user, user_ns, ucounts, group_info).  Those offsets are
exact: init_cred's initialisers are link-time addresses of known symbols."""
import struct

IMG = r"E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\kernel_Image"
CRED = 0x37048d0          # init_cred, image offset
SLOTS = {
    0x3703510: "init_user_ns",
    0x3704978: "init_groups",
}
# other candidates we can name later; scan anything that looks like an image
# pointer inside the first 0x100 bytes and print it.

data = open(IMG, "rb").read()
print("image bytes %#x" % len(data))

blob = data[CRED:CRED + 0x100]
for off in range(0, 0x100, 8):
    v = struct.unpack_from("<Q", blob, off)[0]
    tag = ""
    if v in SLOTS:
        tag = "  <== " + SLOTS[v]
    elif 0 < v < len(data):
        tag = "  (image ptr)"
    print("  +%02x: %016x%s" % (off, v, tag))

print()
for k, name in SLOTS.items():
    hits = [off for off in range(0, 0x100, 4)
            if struct.unpack_from("<Q", blob, off)[0] == k]
    print("%-14s %#x -> slots %s" % (name, k, [hex(h) for h in hits]))
