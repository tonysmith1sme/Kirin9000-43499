import json, sys

ks = json.load(open(r"E:\Kirin9000-43499\_work\out\kallsyms.json"))
# kallsyms.json shape?
if isinstance(ks, dict):
    keys = list(ks.keys())[:5]
    print("dict keys sample:", keys)
    syms = ks.get('symbols') or ks
else:
    syms = ks
    print("list len", len(syms))

items = []
if isinstance(syms, dict):
    for k, v in syms.items():
        try:
            items.append((int(v if isinstance(v, str) else v, 0) if not isinstance(v, int) else v, k))
        except Exception:
            pass
else:
    for e in syms[:3]:
        print("entry sample:", e)
    for e in syms:
        if isinstance(e, dict):
            items.append((e.get('addr') or e.get('value') or 0, e.get('name')))
        elif isinstance(e, (list, tuple)):
            items.append((e[0], e[1]))

items = [(a, n) for a, n in items if isinstance(a, int) and a]
items.sort()
print("parsed", len(items), "symbols")

T = 0x36e3bc8
for lo, hi, label in ((0x36e3b80, 0x36e3d00, "near kptr_restrict"), (0x3eeabf0, 0x3eeacb0, "near boot_id")):
    print("\n--- %s" % label)
    for a, n in items:
        if lo <= a <= hi:
            print("  %#011x %s" % (a, n))
