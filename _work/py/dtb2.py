import struct

p2 = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\dtb.bin'
f = open(p2, 'rb').read()
print('file size 0x%x' % len(f))
print('head:', f[:16].hex())
hdr = struct.unpack_from('>IIII', f, 0)
print('hdr words:', [hex(x) for x in hdr])

# find FDT magics
magic = b'\xd0\x0d\xfe\xed'
idxs = []
start = 0
while True:
    i = f.find(magic, start)
    if i < 0:
        break
    idxs.append(i)
    start = i + 4
print('fdt candidates:', [hex(x) for x in idxs])
