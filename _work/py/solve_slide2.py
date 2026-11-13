import json, collections
d = json.load(open(r'E:\Kirin9000-43499\_work\out\kallsyms.json'))
syms = d['syms']
TEXT = 0xffffffc010000000
items = sorted((a, n) for n, adds in syms.items() for a in adds)
print('symbols:', len(items))

frames = [0xffffffe2c0110a28, 0xffffffe2c0110d94, 0xffffffe2c010e178,
          0xffffffe2c0114818, 0xffffffe2c01146fc, 0xffffffe2c00f290c,
          0xffffffe2c00f2cb8, 0xffffffe2bfd1fe98, 0xffffffe2c20f7a70,
          0xffffffe2c20f79fc, 0xffffffe2bfc82d58, 0xffffffe2c01102e4,
          0xffffffe2c010f03c, 0xffffffe2c00b83a8, 0xffffffe2c020e894,
          0xffffffe2c010ea70, 0xffffffe2c010f2a0]

# low 24 bits appear preserved (suffix 110a28 == 110a28). assume slide % 0x1000000 == 0
by_low = collections.defaultdict(list)
for a, n in items:
    by_low[a & 0xFFFFFF].append((a, n))

cnt = collections.Counter()
for f in frames:
    for a, n in by_low.get(f & 0xFFFFFF, []):
        s = f - a
        if s % 0x1000000 == 0:
            cnt[s] += 1
print('\nslides consistent with low-24 preservation:')
for s, c in cnt.most_common(8):
    print('  slide=%#012x  count=%d  image_base=%#x' % (s, c, TEXT + s))
