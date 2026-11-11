import struct, sys

p2 = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\dtb.bin'
base = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0x60
f = open(p2, 'rb').read()[base:]

magic, totalsize, off_struct, off_strings, off_memrsv, version = struct.unpack_from('>IIIIII', f, 0)
print('fdt at 0x%x magic 0x%x totalsize 0x%x ver %d' % (base, magic, totalsize, version))


def s(off):
    e = f.index(b'\0', off_strings + off)
    return f[off_strings + off:e].decode()


pos = off_struct
depth = 0
names = {}
want = ('memory', 'reg', 'device_type', 'bootargs')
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
        if pth in ('/', '/memory', '/memory@0') or 'memory' in pth.split('/')[-1]:
            print('NODE', pth)
    elif tok == 3:
        ln, no = struct.unpack_from('>II', f, pos)
        pos += 8
        val = f[pos:pos + ln]
        pos += (ln + 3) & ~3
        nm = s(no)
        pth = '/' + '/'.join(names[k] for k in sorted(names) if names[k])
        leaf = names.get(depth, '')
        if nm == 'reg' and ('memory' in leaf):
            for i in range(0, ln, 16):
                a, b = struct.unpack_from('>QQ', val, i)
                print('  %s reg = 0x%x 0x%x' % (pth, a, b))
        elif nm in ('device_type', 'bootargs') and (leaf == '' or 'memory' in leaf or nm == 'bootargs'):
            print('  %s %s = %r' % (pth, nm, val.rstrip(b'\0')[:200]))
    elif tok == 4:
        depth += 1
    elif tok == 2:
        depth -= 1
    elif tok == 9:
        break
