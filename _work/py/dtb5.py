import struct

p2 = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\dtb.bin'
d = open(p2, 'rb').read()

magic = b'\xd0\x0d\xfe\xed'
cands = []
i = 0
while True:
    i = d.find(magic, i)
    if i < 0:
        break
    if i + 40 <= len(d):
        tot, offst, offstr, offrsv, ver = struct.unpack_from('>IIIII', d, i + 4)
        ok = (0 < offst < tot) and (0 < offstr < tot) and (offrsv < tot) and (10 <= ver <= 20) and (i + tot <= len(d) + 0x100000)
        cands.append((i, tot, offst, offstr, offrsv, ver, ok))
    i += 4
for c in cands:
    print('cand at 0x%x totalsize 0x%x struct 0x%x strings 0x%x rsv 0x%x ver %d plausible %s' % c)

# take first plausible
c = [x for x in cands if x[6]][0]
base = c[0]
tot, offst, offstr = c[1], c[2], c[3]
end = base + tot
print('\nstrings area sample:', d[base + offstr:base + offstr + 80])
pos = base + offst
depth = 0
names = {}
nprop = 0
while pos < base + offstr:
    tok, = struct.unpack_from('>II'[0:2], d, pos)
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
        if nprop < 8:
            print('  ' * depth + 'NODE %r' % nm)
        depth += 1
    elif tok == 3:
        ln, no = struct.unpack_from('>II', d, pos)
        pos += 8
        val = d[pos:pos + ln]
        pos = (pos + ln + 3) & ~3
        pname = d[base + offstr + no:d.index(b'\0', base + offstr + no)].decode('latin1')
        nprop += 1
        if nprop < 12:
            print('  ' * depth + 'PROP %s len=%d val=%r' % (pname, ln, val[:48]))
    elif tok == 4:
        depth += 1
    elif tok == 2:
        depth -= 1
    elif tok == 9:
        print('END struct at 0x%x' % (pos - base))
        break
    else:
        print('bad token 0x%x at 0x%x' % (tok, pos - 4))
        break
