import struct

blob = open(r'E:\Kirin9000-43499\work\ghostlock-profile\profile.bin', 'rb').read()
print('file len', len(blob))
magic, ver, fe, be, route, rl = struct.unpack_from('<IHHHHH', blob, 0)
print('magic=%08x ver=%d frontend=%d backend=%d route=%d release_len=%d'
      % (magic, ver, fe, be, route, rl))
p = 16
print('release', blob[p:p + rl])
p += rl
nsec, = struct.unpack_from('<H', blob, p)
p += 2
print('sections', nsec)
for _ in range(nsec):
    nl = blob[p]; p += 1
    nm = blob[p:p + nl].decode(); p += nl
    cnt, = struct.unpack_from('<I', blob, p); p += 4
    print('  %-32s %d (body starts %d)' % (nm, cnt, p))
    for _ in range(cnt):
        kl = blob[p]; p += 1
        k = blob[p:p + kl].decode(); p += kl
        if p + 8 > len(blob):
            print('    OVERRUN at key %s p=%d' % (k, p))
            raise SystemExit
        v, = struct.unpack_from('<Q', blob, p); p += 8
print('end', p, 'of', len(blob), 'delta', len(blob) - p)
