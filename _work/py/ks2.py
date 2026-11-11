import json, sys
sys.path.insert(0, r'E:\Kirin9000-43499\_work\py')
# re-parse quickly from the saved json is not enough (overflow bug), so recompute minimal: patch kallsyms.py logic here
import numpy as np

IMG = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\kernel_Image'
data = open(IMG, 'rb').read()
n = len(data)
p_index, t_st = 0x2c100f8, 0x2c0fd68
tokens = []
idx = [int.from_bytes(data[p_index + 2 * i:p_index + 2 * i + 2], 'little') for i in range(256)]
for i in range(256):
    o = t_st + idx[i]
    e = data.index(b'\0', o)
    tokens.append(data[o:e].decode('latin1'))

def expand(off):
    ln = data[off]; off += 1
    if ln & 0x80:
        ln = (ln & 0x7f) | (data[off] << 7); off += 1
    out = []; skipped = False
    for _ in range(ln):
        t = tokens[data[off]]; off += 1
        for ch in t:
            if skipped: out.append(ch)
            else: skipped = True
    return ''.join(out), off

q, num = 0x290ed60, 213390
relbase = int.from_bytes(data[q:q + 8], 'little')
names_start = (q + 12 + 7) & ~7
off = names_start
syms = []
for k in range(num):
    nm, off = expand(off)
    syms.append(nm)
offs = np.frombuffer(data[q - 4 * num:q], dtype='<i4').astype(np.int64)
addrs = [relbase + int(o) for o in offs]
print('relbase 0x%x num %d' % (relbase, num))
want = ['_text', '_stext', '_head', '_protect_start', '_etext', '_sdata', '_edata', 'init_task',
        'init_cred', 'root_task_group', 'kmalloc_caches', 'nfulnl_logger', 'loggers', 'random_boot_id',
        'sysctl_bootid', 'selinux_enforcing', 'selinux_blob_sizes', 'security_hook_heads',
        'ashmem_misc_fops', 'ashmem_fops', 'anon_pipe_buf_ops', 'noop_llseek', 'copy_splice_read',
        'configfs_read_iter', 'configfs_bin_write_iter', '_end', '__start_rodata']
d = {}
for nm, a in zip(syms, addrs):
    d.setdefault(nm, []).append(a)
for w in want:
    v = d.get(w)
    print('%-28s %s' % (w, ' '.join(hex(x) for x in v) if v else 'MISSING'))
print('total names %d' % len(d))
oj = r'E:\Kirin9000-43499\_work\out\kallsyms.json'
json.dump({'relative_base': relbase, 'count': num, 'syms': d}, open(oj, 'w'), indent=0)
print('wrote', oj)
