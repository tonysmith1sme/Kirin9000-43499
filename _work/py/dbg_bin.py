import importlib.util
import struct

spec = importlib.util.spec_from_file_location(
    'gen', r'E:\Kirin9000-43499\_work\py\gen_profile_bin.py')
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)

blob = gen.build()
print('len', len(blob))
p = 16 + len(gen.RELEASE)
nsec, = struct.unpack_from('<H', blob, p)
p += 2
print('sections', nsec)
for _ in range(nsec):
    nl = blob[p]; p += 1
    nm = blob[p:p + nl].decode(); p += nl
    cnt, = struct.unpack_from('<I', blob, p); p += 4
    print('  %-32s %d  (starts %d)' % (nm, cnt, p))
    for _ in range(cnt):
        kl = blob[p]; p += 1
        k = blob[p:p + kl].decode(); p += kl
        v, = struct.unpack_from('<Q', blob, p); p += 8
print('end', p, 'of', len(blob), 'delta', len(blob) - p)
