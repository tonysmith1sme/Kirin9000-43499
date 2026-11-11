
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
  (unsigned int)(sizeof(struct task_struct)),
  (unsigned int)(offsetof(struct task_struct, pid)),
  (unsigned int)(offsetof(struct task_struct, tgid)),
  (unsigned int)(offsetof(struct task_struct, real_parent)),
  (unsigned int)(offsetof(struct task_struct, parent)),
  (unsigned int)(offsetof(struct task_struct, real_cred)),
  (unsigned int)(offsetof(struct task_struct, cred)),
  (unsigned int)(offsetof(struct task_struct, comm)),
  (unsigned int)(offsetof(struct task_struct, tasks)),
  (unsigned int)(offsetof(struct task_struct, atomic_flags)),
  (unsigned int)(offsetof(struct task_struct, thread_info) + offsetof(struct thread_info, flags)),
  (unsigned int)(offsetof(struct task_struct, seccomp)),
  (unsigned int)(offsetof(struct task_struct, pi_lock)),
  (unsigned int)(offsetof(struct task_struct, pi_waiters)),
  (unsigned int)(offsetof(struct task_struct, pi_top_task)),
  (unsigned int)(offsetof(struct task_struct, pi_blocked_on)),
  (unsigned int)(offsetof(struct task_struct, usage)),
  (unsigned int)(offsetof(struct task_struct, prio)),
  (unsigned int)(offsetof(struct task_struct, normal_prio)),
  (unsigned int)(offsetof(struct task_struct, static_prio)),
  (unsigned int)(offsetof(struct task_struct, sched_task_group)),
  (unsigned int)(offsetof(struct task_struct, mm)),
  (unsigned int)(offsetof(struct task_struct, stack)),
  (unsigned int)(offsetof(struct task_struct, group_leader)),
  (unsigned int)(offsetof(struct task_struct, thread_pid)),
  (unsigned int)(sizeof(struct cred)),
  (unsigned int)(offsetof(struct cred, uid)),
  (unsigned int)(offsetof(struct cred, securebits)),
  (unsigned int)(offsetof(struct cred, cap_inheritable)),
  (unsigned int)(offsetof(struct cred, security)),
  (unsigned int)(sizeof(struct seccomp)),
  (unsigned int)(offsetof(struct seccomp, mode)),
  (unsigned int)(offsetof(struct seccomp, filter_count)),
  (unsigned int)(offsetof(struct seccomp, filter)),
  (unsigned int)(sizeof(struct mm_struct)),
  (unsigned int)(sizeof(struct page)),
  (unsigned int)(offsetof(struct page, compound_head)),
  (unsigned int)(offsetof(struct page, slab_cache)),
  (unsigned int)(offsetof(struct page, page_type)),
  (unsigned int)(offsetof(struct page, flags)),
  (unsigned int)(sizeof(struct pipe_buffer)),
  (unsigned int)(offsetof(struct pipe_buffer, ops)),
  (unsigned int)(offsetof(struct pipe_buffer, flags)),
  (unsigned int)(offsetof(struct pipe_buffer, private)),
  (unsigned int)(sizeof(struct file_operations)),
  (unsigned int)(offsetof(struct file_operations, owner)),
  (unsigned int)(offsetof(struct file_operations, llseek)),
  (unsigned int)(offsetof(struct file_operations, read)),
  (unsigned int)(offsetof(struct file_operations, write)),
  (unsigned int)(offsetof(struct file_operations, read_iter)),
  (unsigned int)(offsetof(struct file_operations, write_iter)),
  (unsigned int)(offsetof(struct file_operations, unlocked_ioctl)),
  (unsigned int)(offsetof(struct file_operations, compat_ioctl)),
  (unsigned int)(offsetof(struct file_operations, mmap)),
  (unsigned int)(offsetof(struct file_operations, open)),
  (unsigned int)(offsetof(struct file_operations, release)),
  (unsigned int)(offsetof(struct file_operations, splice_read)),
  (unsigned int)(offsetof(struct file_operations, show_fdinfo)),
  (unsigned int)(sizeof(struct miscdevice)),
  (unsigned int)(offsetof(struct miscdevice, fops)),
  (unsigned int)(sizeof(struct file)),
  (unsigned int)(offsetof(struct file, f_op)),
  (unsigned int)(offsetof(struct file, private_data)),
  (unsigned int)(sizeof(struct rt_mutex)),
  (unsigned int)(sizeof(((struct rt_mutex *)0)->wait_lock)),
  (unsigned int)(offsetof(struct rt_mutex, waiters)),
  (unsigned int)(offsetof(struct rt_mutex, waiters) + offsetof(struct rb_root_cached, rb_leftmost)),
  (unsigned int)(offsetof(struct rt_mutex, owner)),
  (unsigned int)(sizeof(struct rt_mutex_waiter)),
  (unsigned int)(offsetof(struct rt_mutex_waiter, tree_entry)),
  (unsigned int)(offsetof(struct rt_mutex_waiter, tree_entry) + offsetof(struct rb_node, rb_right)),
  (unsigned int)(offsetof(struct rt_mutex_waiter, tree_entry) + offsetof(struct rb_node, rb_left)),
  (unsigned int)(offsetof(struct rt_mutex_waiter, pi_tree_entry)),
  (unsigned int)(offsetof(struct rt_mutex_waiter, task)),
  (unsigned int)(offsetof(struct rt_mutex_waiter, lock)),
  (unsigned int)(offsetof(struct rt_mutex_waiter, prio)),
  (unsigned int)(offsetof(struct rt_mutex_waiter, deadline)),
  (unsigned int)(sizeof(raw_spinlock_t)),
  (unsigned int)(sizeof(spinlock_t)),
  (unsigned int)(sizeof(struct mutex)),
  (unsigned int)(offsetof(struct mutex, wait_list)),
  (unsigned int)(sizeof(struct rb_node)),
  (unsigned int)(sizeof(struct rb_root_cached)),
  (unsigned int)(sizeof(struct skb_shared_info)),
  (unsigned int)((4096 - ALIGN(sizeof(struct skb_shared_info), 64))),
  (unsigned int)(MAX_SKB_FRAGS),
  (unsigned int)(sizeof(fd_set)),
  (unsigned int)(sizeof(unsigned long)),
  (unsigned int)(BITS_PER_LONG),
  (unsigned int)(KMALLOC_NORMAL),
  (unsigned int)(KMALLOC_RECLAIM),
  (unsigned int)(KMALLOC_DMA),
  (unsigned int)(NR_KMALLOC_TYPES),
  (unsigned int)(KMALLOC_SHIFT_HIGH),
  (unsigned int)(KMALLOC_SHIFT_LOW),
  (unsigned int)(MAX_ORDER),
  (unsigned int)(PAGE_SHIFT),
  (unsigned int)(STRUCT_PAGE_MAX_SHIFT),
  (unsigned int)(PIPE_DEF_BUFFERS),
  (unsigned int)(offsetof(struct task_struct, seccomp)),
  (unsigned int)(offsetof(struct configfs_buffer_probe, count)),
  (unsigned int)(offsetof(struct configfs_buffer_probe, pos)),
  (unsigned int)(offsetof(struct configfs_buffer_probe, page)),
  (unsigned int)(offsetof(struct configfs_buffer_probe, mutex)),
  (unsigned int)(offsetof(struct configfs_buffer_probe, needs_read_fill)),
  (unsigned int)(offsetof(struct configfs_buffer_probe, read_in_progress)),
  (unsigned int)(offsetof(struct configfs_buffer_probe, write_in_progress)),
  (unsigned int)(offsetof(struct configfs_buffer_probe, bin_buffer)),
  (unsigned int)(offsetof(struct configfs_buffer_probe, bin_buffer_size)),
  (unsigned int)(offsetof(struct configfs_buffer_probe, cb_max_size)),
  (unsigned int)(sizeof(struct configfs_buffer_probe)),
  (unsigned int)(sizeof(struct ashmem_area_probe)),
  (unsigned int)(offsetof(struct ashmem_area_probe, name)),
  (unsigned int)(offsetof(struct ashmem_area_probe, unpinned_list)),
  (unsigned int)(offsetof(struct ashmem_area_probe, file)),
  (unsigned int)(offsetof(struct ashmem_area_probe, size)),
};

__attribute__((used, section(".probe_names")))
const char probe_names[] =
  "task_struct_size\0"
  "task_pid\0"
  "task_tgid\0"
  "task_real_parent\0"
  "task_parent\0"
  "task_real_cred\0"
  "task_cred\0"
  "task_comm\0"
  "task_tasks\0"
  "task_atomic_flags\0"
  "task_thread_info_flags\0"
  "task_seccomp\0"
  "task_pi_lock\0"
  "task_pi_waiters\0"
  "task_pi_top_task\0"
  "task_pi_blocked_on\0"
  "task_usage\0"
  "task_prio\0"
  "task_normal_prio\0"
  "task_static_prio\0"
  "task_sched_task_group\0"
  "task_mm\0"
  "task_stack\0"
  "task_group_leader\0"
  "task_thread_pid\0"
  "cred_size\0"
  "cred_uid\0"
  "cred_securebits\0"
  "cred_caps\0"
  "cred_security\0"
  "seccomp_size\0"
  "seccomp_mode\0"
  "seccomp_filter_count\0"
  "seccomp_filter\0"
  "mm_struct_size\0"
  "struct_page_size\0"
  "page_compound_head\0"
  "page_slab_cache\0"
  "page_page_type\0"
  "page_flags\0"
  "pipe_buffer_size\0"
  "pipe_buf_ops_off\0"
  "pipe_buf_flags_off\0"
  "pipe_buf_private_off\0"
  "fops_size\0"
  "fops_owner\0"
  "fops_llseek\0"
  "fops_read\0"
  "fops_write\0"
  "fops_read_iter\0"
  "fops_write_iter\0"
  "fops_ioctl\0"
  "fops_compat_ioctl\0"
  "fops_mmap\0"
  "fops_open\0"
  "fops_release\0"
  "fops_splice_read\0"
  "fops_show_fdinfo\0"
  "miscdevice_size\0"
  "miscdevice_fops\0"
  "file_size\0"
  "file_f_op\0"
  "file_private_data\0"
  "rt_mutex_size\0"
  "rt_mutex_wait_lock_size\0"
  "rt_mutex_waiters\0"
  "rt_mutex_waiters_leftmost\0"
  "rt_mutex_owner\0"
  "waiter_size\0"
  "waiter_tree_entry\0"
  "waiter_tree_right\0"
  "waiter_tree_left\0"
  "waiter_pi_tree_entry\0"
  "waiter_task\0"
  "waiter_lock\0"
  "waiter_prio\0"
  "waiter_deadline\0"
  "raw_spinlock_size\0"
  "spinlock_size\0"
  "mutex_size\0"
  "mutex_wait_list\0"
  "rb_node_size\0"
  "rb_root_cached_size\0"
  "skb_shared_info_size\0"
  "skb_max_head\0"
  "max_skb_frags\0"
  "sizeof_fd_set\0"
  "sizeof_ulong\0"
  "bebits_word\0"
  "kmalloc_normal_type\0"
  "kmalloc_reclaim_type\0"
  "kmalloc_dma_type\0"
  "nr_kmalloc_types\0"
  "kmalloc_shift_high\0"
  "kmalloc_shift_low\0"
  "max_order\0"
  "page_shift_\0"
  "struct_page_max_shift\0"
  "pipe_bufs_default\0"
  "task_seccomp_off2\0"
  "cfg_count\0"
  "cfg_pos\0"
  "cfg_page\0"
  "cfg_mutex\0"
  "cfg_needs_read_fill\0"
  "cfg_read_in_progress\0"
  "cfg_write_in_progress\0"
  "cfg_bin_buffer\0"
  "cfg_bin_buffer_size\0"
  "cfg_cb_max_size\0"
  "cfg_size\0"
  "asma_size\0"
  "asma_name\0"
  "asma_unpinned\0"
  "asma_file\0"
  "asma_size_field\0";
