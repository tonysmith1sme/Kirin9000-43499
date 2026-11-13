import json, bisect
d = json.load(open(r'E:\Kirin9000-43499\_work\out\kallsyms.json'))
items = sorted((a, n) for n, adds in d['syms'].items() for a in adds)
addrs = [a for a, _ in items]
names = [n for _, n in items]
TEXT = 0xffffffc010000000
IMG_END = 0xffffffc014390000

frames = [0xffffffe2c00baabc, 0xffffffe2c0110a28, 0xffffffe2c0110d94,
          0xffffffe2c010e178, 0xffffffe2c0114818, 0xffffffe2c01146fc,
          0xffffffe2c00f290c, 0xffffffe2c00f2cb8, 0xffffffe2bfd1fe98,
          0xffffffe2c20f7a70, 0xffffffe2c20f79fc, 0xffffffe2bfc82d58,
          0xffffffe2c01102e4, 0xffffffe2c010f03c, 0xffffffe2c00b83a8,
          0xffffffe2c020e894, 0xffffffe2c010ea70, 0xffffffe2c010f2a0]


def sym_of(addr, maxgap=0x40000):
    i = bisect.bisect_right(addrs, addr) - 1
    if i < 0:
        return None
    if addr - addrs[i] < maxgap:
        return (names[i], addr - addrs[i])
    return None


# slide is 2MB aligned; frame0 sits inside some function
seen = {}
for a, n in items:
    s = (frames[0] - a) & ~0x1FFFFF
    if s > 0 and s < (1 << 40) and s not in seen:
        seen[s] = n
print('distinct 2M-aligned candidate slides:', len(seen))

scored = []
for s in seen:
    hits = 0
    for f in frames:
        if sym_of(f - s):
            hits += 1
    scored.append((hits, s))
scored.sort(reverse=True)
print('top:')
for hits, s in scored[:5]:
    print('  slide=%#x hits=%d/%d  base=%#x' % (s, hits, len(frames), TEXT + s))

best = scored[0][1]
print('\n=== resolution with slide %#x (text=%#x) ===' % (best, TEXT + best))
for f in frames:
    t = f - best
    r = sym_of(t)
    ok = 'IN-IMAGE' if TEXT <= t < IMG_END else 'OUT'
    print('  %#x -> %#x %-9s %s' % (f, t, ok, ('%s+%#x' % r) if r else '???'))
