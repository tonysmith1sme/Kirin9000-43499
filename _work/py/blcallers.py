import json
import numpy as np

TEXT = 0xffffffc010000000
IMG = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\kernel_Image'
data = open(IMG, 'rb').read()
syms = json.load(open(r'E:\Kirin9000-43499\_work\out\kallsyms.json'))['syms']

text_start = TEXT
text_end = syms['_etext'][0]
n = (text_end - text_start) // 4
words = np.frombuffer(data[text_start - TEXT:text_start - TEXT + n * 4], dtype='<u4')
isbl = (words & 0xFC000000) == 0x94000000
idx = np.nonzero(isbl)[0]
imm = (words[idx] & 0x03FFFFFF).astype(np.int64)
imm = np.where(imm >= (1 << 25), imm - (1 << 26), imm)
targets = idx.astype(np.int64) * 4 + imm * 4

allnames = sorted((v, k) for k, vs in syms.items() for v in vs)


def enclosing(addr):
    lo, hi = 0, len(allnames) - 1
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        if allnames[mid][0] <= addr:
            best = allnames[mid]
            lo = mid + 1
        else:
            hi = mid - 1
    return best


for want in ('rt_mutex_wait_proxy_lock', 'rt_mutex_start_proxy_lock', 'rt_mutex_cleanup_proxy_lock',
             'futex_wait_queue_me', 'rt_mutex_init_waiter'):
    if want not in syms:
        print(want, 'MISSING')
        continue
    for w in syms[want]:
        hits = np.nonzero(targets == (w - text_start))[0]
        print('%s @0x%x : %d callers' % (want, w, len(hits)))
        for h in hits[:12]:
            callsite = text_start + int(idx[h]) * 4
            e = enclosing(callsite)
            print('   call at 0x%x  in %s (+0x%x)' % (callsite, e[1], callsite - e[0]))
