import json, bisect, collections
d = json.load(open(r'E:\Kirin9000-43499\_work\out\kallsyms.json'))
items = sorted((a, n) for n, adds in d['syms'].items() for a in adds)
addrs = [a for a, _ in items]
names = [n for _, n in items]
TEXT = 0xffffffc010000000
print('symbols', len(items), 'text', hex(TEXT), 'last', hex(addrs[-1]))

frames = [0xffffffe2c00baabc, 0xffffffe2c0110a28, 0xffffffe2c0110d94,
          0xffffffe2c010e178, 0xffffffe2c0114818, 0xffffffe2c01146fc,
          0xffffffe2c00f290c, 0xffffffe2c00f2cb8, 0xffffffe2bfd1fe98,
          0xffffffe2c20f7a70, 0xffffffe2c20f79fc, 0xffffffe2bfc82d58,
          0xffffffe2c01102e4, 0xffffffe2c010f03c, 0xffffffe2c00b83a8,
          0xffffffe2c020e894, 0xffffffe2c010ea70, 0xffffffe2c010f2a0]


def sym_of(addr, maxgap=0x20000):
    i = bisect.bisect_right(addrs, addr) - 1
    if i < 0:
        return None
    if addr - addrs[i] < maxgap:
        return (names[i], addr - addrs[i])
    return None


# candidate slides: frame0 minus every symbol, 2MB aligned
cands = []
for a, n in items:
    s = frames[0] - a
    if s % 0x200000 == 0 and 0 < s < (1 << 40):
        cands.append((s, n))
print('candidates from frame0:', len(cands))

scored = []
for s, n0 in cands:
    hits = 0
    for f in frames:
        if sym_of(f - s):
            hits += 1
    scored.append((hits, s, n0))
scored.sort(reverse=True)
print('\ntop candidates by in-symbol hits:')
for hits, s, n0 in scored[:6]:
    print('  slide=%#x hits=%d/%d  (frame0 -> %s)' % (s, hits, len(frames), n0))

best = scored[0]
print('\n=== resolution with slide %#x ===' % best[1])
for f in frames:
    t = f - best[1]
    r = sym_of(t)
    print('  %#x -> %#x  %s' % (f, t, ('%s+%#x' % r) if r else '???'))
print('\nimage base (text) = %#x' % (TEXT + best[1]))
print('slide hex = 0x%x' % best[1])
