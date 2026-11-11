import struct, sys

p2 = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\dtb.bin'
base = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0x60
f = open(p2, 'rb').read()[base:]
magic, totalsize, off_struct, off_strings, off_memrsv, version = struct.unpack_from('>IIIIII', f, 0)
print('fdt 0x%x size 0x%x struct 0x%x strings 0x%x rsv 0x%x' % (base, totalsize, off_struct, off_strings, off_memrsv))


def s(off):
    e = f.index(b'\0', off_strings + off)
    return f[off_strings + off:e].decode()


pos = off_struct
depth = 0
names = {}
while pos < off_strings:
    tok, = struct.unpack_from('>I', f, pos)
    pos += 4
    if tok == 1:
        end = f.index(b'\0', pos)
        nm = f[pos:end].decode()
        pos = end + 1
        names[depth] = nm
        for k in list(names):
            if k > depth:
                del names[k]
        pth = '/' + '/'.join(names[k] for k in sorted(names) if names[k])
        if depth <= 3:
            print('  ' * depth + 'NODE ' + pth)
    elif tok == 3:
        ln, no = struct.unpack_from('>II', f, pos)
        pos += 8
        val = f[pos:pos + ln]
        pos += (ln + 3) & ~3
        nm = s(no)
        if depth <= 2 and (nm in ('reg', 'device_type', 'bootargs', 'compatible', 'model', 'memory') or 'memory' in nm):
            if nm == 'reg' and ln % 16 == 0 and ln <= 32:
                words = struct.unpack_from('>%dQ' % (ln // 8), val, 0)
                print('  ' * (depth + 1) + '%s = %s' % (nm, ' '.join('0x%x' % w for w in words)))
            else:
                print('  ' * (depth + 1) + '%s = %r' % (nm, val[:96]))
    elif tok == 4:
        depth += 1
    elif tok == 2:
        depth -= 1
    elif tok == 9:
        break
