import json

ks = json.load(open(r"_work\out\kallsyms.json"))
base = ks['relative_base']
syms = {n: v[0] - base for n, v in ks['syms'].items()}

# runtime pc of rt_mutex_adjust_prio_chain+0x71c from pstore
pc_run = 0xffffffde6262337c
off_chain = syms['rt_mutex_adjust_prio_chain']
chain_link = base + off_chain
slide = pc_run - 0x71c - chain_link
print("rt_mutex_adjust_prio_chain image off = %#x" % off_chain)
print("slide = %#x  (base+slide = %#x)" % (slide, base + slide))

fault = 0xffffffde656e99ec
img = fault - slide
off = img - base
print("faulting address %#x -> image %#x -> offset %#x" % (fault, img, off))

# nearest symbol
items = sorted((o, n) for n, o in syms.items() if 0 <= o < 0x4700000)
best = None
for o, n in items:
    if o <= off:
        best = (o, n)
    else:
        break
print("nearest symbol: %s + %#x" % (best[1], off - best[0]))
for o, n in items:
    if abs(o - off) < 0x400:
        print("   nearby: %s @ %#x (+%#x)" % (n, o, off - o))
