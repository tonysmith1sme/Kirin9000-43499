import struct, sys

p = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\kernel_Image'
d = open(p, 'rb').read(0x100)
code, = struct.unpack_from('<I', d, 0)
text_offset, = struct.unpack_from('<Q', d, 8)
image_size, = struct.unpack_from('<Q', d, 16)
flags, = struct.unpack_from('<Q', d, 24)
print('code 0x%x magic=%r' % (code, d[0x38:0x3c]))
print('text_offset 0x%x image_size 0x%x flags 0x%x' % (text_offset, image_size, flags))
print('kernel_version bytes: %r' % d[0x20:0x38])

# DTB parse
p2 = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\dtb.bin'
f = open(p2, 'rb').read()
magic, = struct.unpack_from('>I', f, 0)
print('dtb magic 0x%x size 0x%x' % (magic, struct.unpack_from('>I', f, 4)[0]))
off_struct, off_strings, off_rsv = struct.unpack_from('>III', f, 8)


def get_string(off):
    e = f.index(b'\0', off_strings + off)
    return f[off_strings + off:e].decode()


pos = off_struct
depth = 0
path = {}
while pos < off_strings:
    tok, = struct.unpack_from('>I', f, pos)
    pos += 4
    if tok == 1:
        end = f.index(b'\0', pos)
        name = f[pos:end].decode()
        pos = end + 1
        path[depth] = name
        for k in list(path):
            if k > depth:
                del path[k]
        pth = '/' + '/'.join(path[k] for k in sorted(path) if path[k])
        if 'memory' in pth.lower() or pth == '/':
            print('NODE', pth)
    elif tok == 3:
        ln, no = struct.unpack_from('>II', f, pos)
        pos += 8
        val = f[pos:pos + ln]
        pos += (ln + 3) & ~3
        nm = get_string(no)
        pth = '/' + '/'.join(path[k] for k in sorted(path) if path[k])
        if ('memory' in pth.lower() or nm in ('device_type', 'bootargs')) and nm in ('reg', 'device_type', 'bootargs'):
            if nm == 'reg' and ln % 16 == 0:
                for i in range(0, ln, 16):
                    a, b = struct.unpack_from('>QQ', val, i)
                    print('  %s reg[%d] = 0x%x 0x%x' % (pth, i // 16, a, b))
            elif nm != 'reg':
                print('  %s %s = %r' % (pth, nm, val.rstrip(b'\0')))
    elif tok == 4:
        depth += 1
    elif tok == 2:
        depth -= 1
    elif tok == 9:
        break
