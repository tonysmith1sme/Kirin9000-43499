import json, sys, collections

P = r'E:\Kirin9000-43499\_work\out\kallsyms.json'
d = json.load(open(P))
syms = d['syms']
TEXT = 0xffffffc010000000

# flatten
items = []
for name, adds in syms.items():
    for a in adds:
        items.append((a, name))
items.sort()
print('symbols:', len(items))

frames = [
    0xffffffe2c0110a28, 0xffffffe2c0110d94, 0xffffffe2c010e178,
    0xffffffe2c0114818, 0xffffffe2c01146fc, 0xffffffe2c00f290c,
    0xffffffe2c00f2cb8, 0xffffffe2bfd1fe98, 0xffffffe2c20f7a70,
    0xffffffe2c20f79fc, 0xffffffe2bfc82d58,
    0xffffffe2c01102e4, 0xffffffe2c010f03c, 0xffffffe2c00b83a8,
    0xffffffe2c020e894, 0xffffffe2c010ea70, 0xffffffe2c010f2a0,
]

MASK39 = (1 << 39) - 1
cnt = collections.Counter()
for P_ in frames:
    for a, n in items:
        # tolerate PAC in high bits: compare low 39 bits
        s = (P_ - a) & MASK39
        if s % 0x100000 == 0:
            cnt[s] += 1
print('\ntop 2MB-aligned slides (low-39 arithmetic):')
for s, c in cnt.most_common(10):
    print('  slide=%#x count=%d' % (s, c))

# also plain subtraction
cnt2 = collections.Counter()
for P_ in frames:
    for a, n in items:
        s = P_ - a
        if s % 0x100000 == 0 and abs(s) < (1 << 34):
            cnt2[s] += 1
print('\ntop 2MB-aligned slides (plain 64-bit):')
for s, c in cnt2.most_common(10):
    print('  slide=%#x count=%d' % (s, c))

# where do the low-24-bit patterns land with best slide?
best = cnt.most_common(1)[0][0] if cnt else 0
print('\nbest slide %#x -> image base %#x' % (best, (TEXT + best) & MASK39))
for P_ in frames:
    want = (P_ - best) & MASK39
    # find symbol containing it
    hit = None
    for a, n in items:
        if a <= want < a + 0x4000:
            hit = (a, n)
    print('  %#x -> %#x  %s' % (P_, want, ('%s+%#x' % (hit[1], want - hit[0])) if hit else '?'))
