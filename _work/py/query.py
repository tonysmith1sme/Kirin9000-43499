import json, re, sys
d = json.load(open(r'E:\Kirin9000-43499\_work\out\kallsyms.json'))
syms = d['syms']
TEXT = 0xffffffc010000000
want = ['ashmem_fops', 'ashmem_misc', 'ashmem_open', 'ashmem_release', 'ashmem_mmap',
        'ashmem_ioctl', 'compat_ashmem_ioctl', 'ashmem_show_fdinfo', 'ashmem_read_iter',
        'ashmem_llseek', 'ashmem_set_name', 'is_ashmem_file',
        'configfs_read_file', 'configfs_write_file', 'configfs_read_bin_file',
        'configfs_write_bin_file', 'configfs_read_iter', 'configfs_bin_write_iter',
        'copy_splice_read', 'noop_llseek', 'init_task', 'init_cred', 'root_task_group',
        'kmalloc_caches', 'nfulnl_logger', 'loggers', 'nf_loggers', 'random_boot_id',
        'sysctl_bootid', 'boot_id', 'selinux_enforcing', 'selinux_blob_sizes',
        'security_hook_heads', 'anon_pipe_buf_ops', 'memstart_addr', 'kimage_vaddr',
        'pipe_buf_ops', 'page_offset_base', 'vmemmap_base', 'phys_base',
        'selinux_state', 'init_mm', 'root_user', 'init_groups']
for w in want:
    v = syms.get(w)
    print('%-28s %s' % (w, ' '.join('%s(+0x%x)' % (hex(x), x - TEXT) for x in v) if v else 'MISSING'))

print('\n--- fuzzy: names containing key fragments')
for frag in ('ashmem', 'bootid', 'boot_id', 'enforcing', 'blob_sizes', 'loggers', 'splice_read',
             'configfs_read', 'configfs_write', 'selinux_state'):
    hits = [n for n in syms if frag in n][:14]
    print('%-14s %s' % (frag, ', '.join(hits)))
