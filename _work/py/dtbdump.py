import struct, sys

p2 = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\dtb.bin'
d = open(p2, 'rb').read()
base = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0x60
tot, offst, offstr, offrsv = struct.unpack_from('>IIII', d, base + 4)
strbase = base + offstr
pos = base + offst
depth = 0
names = {}
props = {}
allnode = []


def cstr(o):
    e = d.index(b'\0', o)
    return d[o:e].decode('latin1')


while True:
    tok = struct.unpack_from('>I', d, pos)[0]
    pos += 4
    if tok == 1:
        e = d.index(b'\0', pos)
        nm = d[pos:e].decode('latin1')
        pos = (e + 1 + 3) & ~3
        names[depth] = nm
        for k in list(names):
            if k > depth:
                del names[k]
        props[id(names)] = props.get(id(names), {})
        depth += 1
        props = {}
        cur = '/' + '/'.join(names[k] for k in sorted(names) if names[k])
    elif tok == 3:
        ln, no = struct.unpack_from('>II', d, pos)
        pos += 8
        val = d[pos:pos + ln]
        pos = (pos + ln + 3) & ~3
        props[cstr(strbase + no)] = val
    elif tok == 2:
        cur = '/' + '/'.join(names[k] for k in sorted(names) if names[k])
        allnode.append((cur, dict(props)))
        props = {}
        depth -= 1
    elif tok == 4:
        pass
    elif tok == 9:
        break

print('nodes:', len(allnode))
for path, pr in allnode:
    leaf = path.rsplit('/', 1)[-1]
    if 'memory' in leaf or leaf in ('', 'chosen', 'reserved-memory'):
        print('NODE', path, {k: (v[:64].hex() if k not in ('bootargs', 'model', 'compatible', 'device_type') else v.rstrip(b'\0')) for k, v in pr.items()})
    elif leaf == 'memory' or 'memory@' in leaf:
        print('NODE', path, pr)
