#!/usr/bin/env python3
"""Generate a kernel-struct offset probe, compile it with NDK clang for aarch64,
then decode the values from .rodata of the resulting object file."""
import json
import os
import subprocess
import sys

KDIR = r'E:\Kirin9000-43499\NOP-AN00-AN00P-AN01P_HarmonyOS3_0_0_opensource_tar\Code_Opensource\kernel'
WORK = r'E:\Kirin9000-43499\_work'
GEN = os.path.join(WORK, 'gen')
NDKBIN = os.path.join(WORK, r'android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin')
CLANG = os.path.join(NDKBIN, 'clang.exe')
OBJCOPY = os.path.join(NDKBIN, 'llvm-objcopy.exe')

PROBE_C = os.path.join(WORK, 'probe.c')
PROBE_O = os.path.join(WORK, 'probe.o')
PROBE_BIN = os.path.join(WORK, 'probe.rodata')

STRUCT_EXPRS = [
    # ---- task_struct
    ('task_struct_size', 'sizeof(struct task_struct)'),
    ('task_pid', 'offsetof(struct task_struct, pid)'),
    ('task_tgid', 'offsetof(struct task_struct, tgid)'),
    ('task_real_parent', 'offsetof(struct task_struct, real_parent)'),
    ('task_parent', 'offsetof(struct task_struct, parent)'),
    ('task_real_cred', 'offsetof(struct task_struct, real_cred)'),
    ('task_cred', 'offsetof(struct task_struct, cred)'),
    ('task_comm', 'offsetof(struct task_struct, comm)'),
    ('task_tasks', 'offsetof(struct task_struct, tasks)'),
    ('task_atomic_flags', 'offsetof(struct task_struct, atomic_flags)'),
    ('task_thread_info_flags', 'offsetof(struct task_struct, thread_info) + offsetof(struct thread_info, flags)'),
    ('task_seccomp', 'offsetof(struct task_struct, seccomp)'),
    ('task_pi_lock', 'offsetof(struct task_struct, pi_lock)'),
    ('task_pi_waiters', 'offsetof(struct task_struct, pi_waiters)'),
    ('task_pi_top_task', 'offsetof(struct task_struct, pi_top_task)'),
    ('task_pi_blocked_on', 'offsetof(struct task_struct, pi_blocked_on)'),
    ('task_usage', 'offsetof(struct task_struct, usage)'),
    ('task_prio', 'offsetof(struct task_struct, prio)'),
    ('task_normal_prio', 'offsetof(struct task_struct, normal_prio)'),
    ('task_static_prio', 'offsetof(struct task_struct, static_prio)'),
    ('task_sched_task_group', 'offsetof(struct task_struct, sched_task_group)'),
    ('task_mm', 'offsetof(struct task_struct, mm)'),
    ('task_stack', 'offsetof(struct task_struct, stack)'),
    ('task_group_leader', 'offsetof(struct task_struct, group_leader)'),
    ('task_thread_pid', 'offsetof(struct task_struct, thread_pid)'),
    # ---- cred / seccomp / mm
    ('cred_size', 'sizeof(struct cred)'),
    ('cred_uid', 'offsetof(struct cred, uid)'),
    ('cred_securebits', 'offsetof(struct cred, securebits)'),
    ('cred_caps', 'offsetof(struct cred, cap_inheritable)'),
    ('cred_security', 'offsetof(struct cred, security)'),
    ('seccomp_size', 'sizeof(struct seccomp)'),
    ('seccomp_mode', 'offsetof(struct seccomp, mode)'),
    ('seccomp_filter_count', 'offsetof(struct seccomp, filter_count)'),
    ('seccomp_filter', 'offsetof(struct seccomp, filter)'),
    ('mm_struct_size', 'sizeof(struct mm_struct)'),
    # ---- page / slab / pipe
    ('struct_page_size', 'sizeof(struct page)'),
    ('page_compound_head', 'offsetof(struct page, compound_head)'),
    ('page_slab_cache', 'offsetof(struct page, slab_cache)'),
    ('page_page_type', 'offsetof(struct page, page_type)'),
    ('page_flags', 'offsetof(struct page, flags)'),
    ('pipe_buffer_size', 'sizeof(struct pipe_buffer)'),
    ('pipe_buf_ops_off', 'offsetof(struct pipe_buffer, ops)'),
    ('pipe_buf_flags_off', 'offsetof(struct pipe_buffer, flags)'),
    ('pipe_buf_private_off', 'offsetof(struct pipe_buffer, private)'),
    # ---- file_operations / miscdevice
    ('fops_size', 'sizeof(struct file_operations)'),
    ('fops_owner', 'offsetof(struct file_operations, owner)'),
    ('fops_llseek', 'offsetof(struct file_operations, llseek)'),
    ('fops_read', 'offsetof(struct file_operations, read)'),
    ('fops_write', 'offsetof(struct file_operations, write)'),
    ('fops_read_iter', 'offsetof(struct file_operations, read_iter)'),
    ('fops_write_iter', 'offsetof(struct file_operations, write_iter)'),
    ('fops_ioctl', 'offsetof(struct file_operations, unlocked_ioctl)'),
    ('fops_compat_ioctl', 'offsetof(struct file_operations, compat_ioctl)'),
    ('fops_mmap', 'offsetof(struct file_operations, mmap)'),
    ('fops_open', 'offsetof(struct file_operations, open)'),
    ('fops_release', 'offsetof(struct file_operations, release)'),
    ('fops_splice_read', 'offsetof(struct file_operations, splice_read)'),
    ('fops_show_fdinfo', 'offsetof(struct file_operations, show_fdinfo)'),
    ('miscdevice_size', 'sizeof(struct miscdevice)'),
    ('miscdevice_fops', 'offsetof(struct miscdevice, fops)'),
    ('file_size', 'sizeof(struct file)'),
    ('file_f_op', 'offsetof(struct file, f_op)'),
    ('file_private_data', 'offsetof(struct file, private_data)'),
    # ---- rtmutex
    ('rt_mutex_size', 'sizeof(struct rt_mutex)'),
    ('rt_mutex_wait_lock_size', 'sizeof(((struct rt_mutex *)0)->wait_lock)'),
    ('rt_mutex_waiters', 'offsetof(struct rt_mutex, waiters)'),
    ('rt_mutex_waiters_leftmost', 'offsetof(struct rt_mutex, waiters) + offsetof(struct rb_root_cached, rb_leftmost)'),
    ('rt_mutex_owner', 'offsetof(struct rt_mutex, owner)'),
    ('waiter_size', 'sizeof(struct rt_mutex_waiter)'),
    ('waiter_tree_entry', 'offsetof(struct rt_mutex_waiter, tree_entry)'),
    ('waiter_tree_right', 'offsetof(struct rt_mutex_waiter, tree_entry) + offsetof(struct rb_node, rb_right)'),
    ('waiter_tree_left', 'offsetof(struct rt_mutex_waiter, tree_entry) + offsetof(struct rb_node, rb_left)'),
    ('waiter_pi_tree_entry', 'offsetof(struct rt_mutex_waiter, pi_tree_entry)'),
    ('waiter_task', 'offsetof(struct rt_mutex_waiter, task)'),
    ('waiter_lock', 'offsetof(struct rt_mutex_waiter, lock)'),
    ('waiter_prio', 'offsetof(struct rt_mutex_waiter, prio)'),
    ('waiter_deadline', 'offsetof(struct rt_mutex_waiter, deadline)'),
    # ---- spinlock / mutex / rb
    ('raw_spinlock_size', 'sizeof(raw_spinlock_t)'),
    ('spinlock_size', 'sizeof(spinlock_t)'),
    ('mutex_size', 'sizeof(struct mutex)'),
    ('mutex_wait_list', 'offsetof(struct mutex, wait_list)'),
    ('rb_node_size', 'sizeof(struct rb_node)'),
    ('rb_root_cached_size', 'sizeof(struct rb_root_cached)'),
    # ---- skb
    ('skb_shared_info_size', 'sizeof(struct skb_shared_info)'),
    ('skb_max_head', '(4096 - ALIGN(sizeof(struct skb_shared_info), 64))'),
    ('max_skb_frags', 'MAX_SKB_FRAGS'),
    # ---- fd_set / select bits
    ('sizeof_fd_set', 'sizeof(fd_set)'),
    ('sizeof_ulong', 'sizeof(unsigned long)'),
    ('bebits_word', 'BITS_PER_LONG'),
]

STRUCT_EXPRS += [
    ('kmalloc_normal_type', 'KMALLOC_NORMAL'),
    ('kmalloc_reclaim_type', 'KMALLOC_RECLAIM'),
    ('kmalloc_dma_type', 'KMALLOC_DMA'),
    ('nr_kmalloc_types', 'NR_KMALLOC_TYPES'),
    ('kmalloc_shift_high', 'KMALLOC_SHIFT_HIGH'),
    ('kmalloc_shift_low', 'KMALLOC_SHIFT_LOW'),
    ('max_order', 'MAX_ORDER'),
    ('page_shift_', 'PAGE_SHIFT'),
    ('struct_page_max_shift', 'STRUCT_PAGE_MAX_SHIFT'),
    ('pipe_bufs_default', 'PIPE_DEF_BUFFERS'),
    ('task_seccomp_off2', 'offsetof(struct task_struct, seccomp)'),
]

STRUCT_EXPRS += [
    ('cfg_count', 'offsetof(struct configfs_buffer_probe, count)'),
    ('cfg_pos', 'offsetof(struct configfs_buffer_probe, pos)'),
    ('cfg_page', 'offsetof(struct configfs_buffer_probe, page)'),
    ('cfg_mutex', 'offsetof(struct configfs_buffer_probe, mutex)'),
    ('cfg_needs_read_fill', 'offsetof(struct configfs_buffer_probe, needs_read_fill)'),
    ('cfg_read_in_progress', 'offsetof(struct configfs_buffer_probe, read_in_progress)'),
    ('cfg_write_in_progress', 'offsetof(struct configfs_buffer_probe, write_in_progress)'),
    ('cfg_bin_buffer', 'offsetof(struct configfs_buffer_probe, bin_buffer)'),
    ('cfg_bin_buffer_size', 'offsetof(struct configfs_buffer_probe, bin_buffer_size)'),
    ('cfg_cb_max_size', 'offsetof(struct configfs_buffer_probe, cb_max_size)'),
    ('cfg_size', 'sizeof(struct configfs_buffer_probe)'),
    ('asma_size', 'sizeof(struct ashmem_area_probe)'),
    ('asma_name', 'offsetof(struct ashmem_area_probe, name)'),
    ('asma_unpinned', 'offsetof(struct ashmem_area_probe, unpinned_list)'),
    ('asma_file', 'offsetof(struct ashmem_area_probe, file)'),
    ('asma_size_field', 'offsetof(struct ashmem_area_probe, size)'),
]

HEADER = r'''
#include <linux/kconfig.h>
#include <linux/types.h>
#include <linux/stddef.h>
#include <linux/compiler.h>
#include <linux/compiler_types.h>
#include <linux/thread_info.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/cred.h>
#include <linux/seccomp.h>
#include <linux/mm_types.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/pipe_fs_i.h>
#include <linux/rtmutex.h>
#include <linux/spinlock_types.h>
#include <linux/mutex.h>
#include <linux/rbtree.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/wait.h>
#include <asm/rwonce.h>
#include "rtmutex_common.h"

/* verbatim copies of private kernel structs (fs/configfs/file.c, ashmem.c) */
struct configfs_buffer_probe {
	size_t			count;
	loff_t			pos;
	char			* page;
	struct configfs_item_operations	* ops;
	struct mutex		mutex;
	int			needs_read_fill;
	bool			read_in_progress;
	bool			write_in_progress;
	char			*bin_buffer;
	int			bin_buffer_size;
	int			cb_max_size;
	struct config_item	*item;
	struct module		*owner;
	union {
		struct configfs_attribute	*attr;
		struct configfs_bin_attribute	*bin_attr;
	};
};

#define ASHMEM_FULL_NAME_LEN 256
struct ashmem_area_probe {
	char name[ASHMEM_FULL_NAME_LEN];
	struct list_head unpinned_list;
	struct file *file;
	size_t size;
	unsigned long prot_mask;
};

__attribute__((used, section(".probe_vals")))
const unsigned int probe_values[] = {
'''

FOOTER = r'''
};

__attribute__((used, section(".probe_names")))
const char probe_names[] =
'''


def build_asm_wrappers():
    """Replicates kbuild's asm-generic wrapper generation for headers the
    arm64 arch does not provide itself."""
    pairs = [
        (os.path.join(KDIR, 'include', 'asm-generic'),
         os.path.join(GEN, 'asm'),
         [os.path.join(KDIR, 'arch', 'arm64', 'include', 'asm')]),
        (os.path.join(KDIR, 'include', 'uapi', 'asm-generic'),
         os.path.join(GEN, 'uapi', 'asm'),
         [os.path.join(KDIR, 'arch', 'arm64', 'include', 'uapi', 'asm')]),
    ]
    made = 0
    for src_dir, dst_dir, arch_dirs in pairs:
        os.makedirs(dst_dir, exist_ok=True)
        for fn in os.listdir(src_dir):
            if not fn.endswith('.h'):
                continue
            if any(os.path.exists(os.path.join(d, fn)) for d in arch_dirs):
                continue
            with open(os.path.join(dst_dir, fn), 'w', newline='\n') as f:
                f.write('#include <asm-generic/%s>\n' % fn)
            made += 1
    print('asm-generic wrappers: %d' % made)


def main():
    build_asm_wrappers()
    body = []
    names = []
    for name, expr in STRUCT_EXPRS:
        body.append('  (unsigned int)(%s),' % expr)
        names.append(name)
    src = HEADER + '\n'.join(body) + FOOTER
    src += '\n'.join('  "%s\\0"' % n for n in names) + ';\n'
    open(PROBE_C, 'w', newline='\n').write(src)

    cmd = [CLANG, '--target=aarch64-linux-gnu', '-nostdinc', '-O0', '-c',
           '-isystem', os.path.join(NDKBIN, '..', 'lib', 'clang', '18', 'include'),
           '-D__KERNEL__', '-DKBUILD_MODNAME=\\"probe\\"', '-DKBUILD_BASENAME=\\"probe\\"',
           '-fno-strict-aliasing', '-fno-common', '-fno-delete-null-pointer-checks',
           '-Wno-everything', '-D__BITS_PER_LONG=64',
           '-include', os.path.join(GEN, 'generated', 'autoconf.h'),
           '-I', os.path.join(GEN),
           '-I', os.path.join(KDIR, 'include'),
           '-I', os.path.join(KDIR, 'arch', 'arm64', 'include'),
           '-I', os.path.join(GEN, 'uapi'),
           '-I', os.path.join(KDIR, 'include', 'uapi'),
           '-I', os.path.join(KDIR, 'arch', 'arm64', 'include', 'uapi'),
           '-I', os.path.join(KDIR, 'kernel', 'locking'),
           PROBE_C, '-o', PROBE_O]
    print('CMD: ' + ' '.join(cmd))
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        print(p.stdout)
        print(p.stderr[-8000:])
        sys.exit(1)
    print('compiled ok')

    for sec, out in (('.probe_vals', PROBE_BIN),):
        subprocess.run([OBJCOPY, '--dump-section', '%s=%s' % (sec, out), PROBE_O], check=True)

    raw = open(PROBE_BIN, 'rb').read()
    vals = [int.from_bytes(raw[i:i + 4], 'little') for i in range(0, len(raw), 4)]
    out = {}
    for n, v in zip(names, vals):
        out[n] = v
    json.dump(out, open(os.path.join(WORK, 'out', 'offsets.json'), 'w'), indent=1)
    for n, v in zip(names, vals):
        print('%-28s 0x%x (%d)' % (n, v, v))


main()
