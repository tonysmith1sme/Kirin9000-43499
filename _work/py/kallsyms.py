#!/usr/bin/env python3
"""Extract kallsyms from a raw arm64 Image (5.10, KALLSYMS_ALL, BASE_RELATIVE)."""
import json
import sys
import numpy as np

IMG = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\kernel_Image'
OUT = r'E:\Kirin9000-43499\_work\out\kallsyms.json'

data = open(IMG, 'rb').read()
n = len(data)
print('image size 0x%x' % n)

# ---------------------------------------------------------------- token_index
arr = np.frombuffer(data, dtype='<u2', count=n // 2)
di = arr[1:].astype(np.int32) - arr[:-1].astype(np.int32)
bad = (di <= 0) | (di > 40)
cb = np.concatenate([[0], np.cumsum(bad)])
W = 255
valid = (cb[W:] - cb[:-W]) == 0
cand = np.nonzero(valid)[0]
print('monotonic u16 windows: %d' % len(cand))
token_cands = []
for i in cand:
    if arr[i] == 0 and arr[i + 255] < 6000:
        token_cands.append(int(i) * 2)
print('token_index candidates: %s' % [hex(c) for c in token_cands[:20]])


def find_token_table(p):
    """p = file offset of the 512-byte token_index array."""
    idx = [int(arr[p // 2 + i]) for i in range(256)]
    for st in range(p - 1, max(0, p - 6000), -1):
        if st + idx[255] >= p:
            continue
        ok = True
        for i in (1, 2, 3, 128, 254, 255):
            o = st + idx[i]
            if o >= p or data[o - 1] != 0:
                ok = False
                break
        if not ok:
            continue
        # full verification
        offs = []
        cur = st
        good = True
        for i in range(256):
            e = data.index(b'\0', cur)
            offs.append(cur - st)
            cur = e + 1
            if len(offs) == 256:
                break
        if offs != idx:
            continue
        if p - cur > 8:
            continue
        return st, idx, cur
    return None


tt = None
for p in token_cands:
    r = find_token_table(p)
    if r:
        tt = (p,) + r
        break
if not tt:
    print('FAILED to find token table')
    sys.exit(1)
p_index, t_st, t_idx, t_end = tt
print('token_table @0x%x  token_index @0x%x  (end 0x%x, gap %d)' % (t_st, p_index, t_end, p_index - t_end))
tokens = []
for i in range(256):
    o = t_st + t_idx[i]
    e = data.index(b'\0', o)
    tokens.append(data[o:e].decode('latin1'))
print('sample tokens: %r' % tokens[:12])


def expand(off):
    ln = data[off]
    off += 1
    if ln & 0x80:
        ln = (ln & 0x7f) | (data[off] << 7)
        off += 1
    out = []
    skipped = False
    for _ in range(ln):
        t = tokens[data[off]]
        off += 1
        for ch in t:
            if skipped:
                out.append(ch)
            else:
                skipped = True
    return ''.join(out), off


# ------------------------------------------------- relative_base + num_syms
u64 = np.frombuffer(data[:n // 8 * 8], dtype='<u8')
sel = np.nonzero((u64 >= 0xffff000000000000) & (u64 <= 0xffffffffffffffff))[0]
print('canonical u64 slots: %d' % len(sel))
found = None
for i in sel:
    q = int(i) * 8
    if q + 12 > p_index:
        continue
    num = int.from_bytes(data[q + 8:q + 12], 'little')
    if not (40000 <= num <= 400000):
        continue
    names_start = (q + 12 + 7) & ~7
    if names_start + num > p_index:
        continue
    # decode names
    try:
        off = names_start
        syms = []
        mpos = []
        for k in range(num):
            if k % 256 == 0:
                mpos.append(off - names_start)
            nm, off = expand(off)
            syms.append(nm)
    except Exception:
        continue
    markers_sz = ((num + 255) // 256) * 4
    mstart = (off + 7) & ~7
    if not (mstart + markers_sz <= t_st <= mstart + markers_sz + 8):
        continue
    mk = np.frombuffer(data[mstart:mstart + markers_sz], dtype='<u4')
    if len(mk) != (num + 255) // 256 or int(mk[0]) != 0:
        continue
    if list(int(x) for x in mk) != mpos:
        continue
    found = (q, num, names_start, syms, mstart, mk)
    print('FOUND: relative_base@0x%x = 0x%x  num_syms=%d  names@0x%x  markers@0x%x'
          % (q, u64[i], num, names_start, mstart))
    break

if not found:
    print('FAILED to locate kallsyms arrays')
    sys.exit(1)

q, num, names_start, syms, markers_start, mk = found
relbase = int(u64[q // 8])
offs = np.frombuffer(data[q - 4 * num:q], dtype='<i4')
print('first 5 syms: %r' % syms[:5])
print('last 3 syms: %r' % syms[-3:])
addrs = relbase + offs.astype(np.int64)
print('addr range: 0x%x .. 0x%x' % (addrs.min(), addrs.max()))
print('offsets monotonic: %s' % bool(np.all(np.diff(offs.astype(np.int64)) >= 0)))

syms_out = {}
for nm, a in zip(syms, addrs.tolist()):
    if not nm:
        continue
    syms_out.setdefault(nm, []).append(a)

import os
os.makedirs(os.path.dirname(OUT), exist_ok=True)
json.dump({'relative_base': relbase, 'count': num,
           'syms': {k: v for k, v in syms_out.items()}, },
          open(OUT, 'w'), indent=0)
print('wrote %s  (%d names, %d total)' % (OUT, len(syms_out), num))
