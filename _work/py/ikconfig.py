import gzip, io, re, zlib

IMG = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\kernel_Image'
data = open(IMG, 'rb').read()

# 1) plain-text config?
i = data.find(b'CONFIG_ARM64_VA_BITS=')
print('plain CONFIG_ARM64_VA_BITS at', i)
i2 = data.find(b'# Automatically generated file; DO NOT EDIT.')
print('generated-config header at', i2)

# 2) gzip streams (IKCONFIG embeds /proc/config.gz data)
found = []
pos = 0
while True:
    pos = data.find(b'\x1f\x8b\x08', pos)
    if pos < 0:
        break
    found.append(pos)
    pos += 3
print('gzip candidates:', len(found))
for p in found[:200]:
    chunk = data[p:p + 3000000]
    try:
        out = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(chunk)
    except Exception:
        continue
    if b'CONFIG_ARM64_VA_BITS' in out or b'CONFIG_LOCALVERSION' in out:
        print('IKCONFIG gzip at 0x%x len %d' % (p, len(out)))
        open(r'E:\Kirin9000-43499\_work\out\kernel.config', 'wb').write(out)
        print(out[:300].decode('latin1'))
        break
