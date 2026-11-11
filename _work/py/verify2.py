import json, struct

TEXT = 0xffffffc010000000
IMG = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\kernel_Image'
data = open(IMG, 'rb').read()
syms = json.load(open(r'E:\Kirin9000-43499\_work\out\kallsyms.json'))['syms']
off = json.load(open(r'E:\Kirin9000-43499\_work\out\offsets.json'))


def rd(a, n):
    return data[a - TEXT:a - TEXT + n]


it = syms['init_task'][0]
ic = syms['init_cred'][0]
rtg = syms['root_task_group'][0]
blob = rd(it, 0x1200)
print('nonzero bytes in first 0x1200: %d' % sum(1 for b in blob if b))
i = blob.find(b'swapper/0')
print('"swapper/0" at +0x%x' % i if i >= 0 else 'swapper not found')
for name, val in (('init_cred', ic), ('root_task_group', rtg), ('init_task', it)):
    hits = []
    for o in range(0, 0x1200 - 8, 8):
        v = struct.unpack_from('<Q', blob, o)[0]
        if v == val:
            hits.append(hex(o))
    print('%s pointer at offsets: %s' % (name, hits))

print('\ninit_task header dump (first 0x40):', blob[:0x40].hex())
print('around 0x9f0:', blob[0x9f0:0xa40].hex())
print('around 0x720:', blob[0x720:0x760].hex())

# init_cred dump
b2 = rd(ic, 0xc0)
print('\ninit_cred usage=%d uid=%d gid=%d securebits=%d' % (
    struct.unpack_from('<I', b2, 0)[0], struct.unpack_from('<I', b2, 4)[0],
    struct.unpack_from('<I', b2, 8)[0], struct.unpack_from('<I', b2, 36)[0]))
print('init_cred caps area:', b2[40:80].hex())
print('init_cred security ptr @0x78 = 0x%x' % struct.unpack_from('<Q', b2, 0x78)[0])
for o in range(0, 0xc0 - 8, 8):
    v = struct.unpack_from('<Q', b2, o)[0]
    if 0xffffffc010000000 <= v <= 0xffffffc015000000:
        print('  cred+0x%02x = 0x%x' % (o, v))
