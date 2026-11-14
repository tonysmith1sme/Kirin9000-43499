import json

ks = json.load(open(r"_work\out\kallsyms.json"))
base = ks['relative_base']
syms = {n: v[0] - base for n, v in ks['syms'].items()}

# two independent runtime anchors from the pstore trace
pc_chain = 0xffffffde6262337c - 0x71c          # rt_mutex_adjust_prio_chain
pc_ipi = 0xffffffde6454caf0 - 0xec            # dfx_ipi_cpu_stop

for name, pc in (('rt_mutex_adjust_prio_chain', pc_chain), ('dfx_ipi_cpu_stop', pc_ipi)):
    for cand in (name, '_' + name, name + '.cold'):
        if cand in syms:
            slide = pc - (base + syms[cand])
            print("%-30s off=%#010x slide=%#x" % (cand, syms[cand], slide))
            break
    else:
        print("%-30s NOT FOUND in kallsyms" % name)

# decode the faulting address with the slide that both anchors agree on
slide = pc_ipi - (base + syms['dfx_ipi_cpu_stop'])
print("\nusing slide=%#x (from dfx_ipi_cpu_stop)" % slide)
fault = 0xffffffde656e99ec
off = fault - slide - base
print("fault %#x -> image offset %#x" % (fault, off))
items = sorted((o, n) for n, o in syms.items() if 0 <= o < 0x4700000)
best = None
for o, n in items:
    if o <= off:
        best = (o, n)
    else:
        break
print("nearest: %s + %#x" % (best[1], off - best[0]))
