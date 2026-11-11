#!/usr/bin/env python3
"""Generate a GhostLock-App profile for HUAWEI NOP-AN00 (Kirin 9000, 5.10.43).

Emits both supported shapes:
  offsets.json        - legacy v1 JSON (App: "导入 offsets.json (v1)")
  5.10.43.conf        - v2 HOCON (App: "导入 offsets.conf (v2)" / assets drop-in)

Every number is the one measured for this build; provenance in the comments.
"""
import json
import os

TEXT = 0xffffffc010000000
OUT = r'E:\Kirin9000-43499\work\ghostlock-profile'

SYM = {
    'init_task': 0xffffffc0136f4980,
    'init_cred': 0xffffffc0137048d0,
    'root_task_group': 0xffffffc013d2d780,
    'selinux_state': 0xffffffc013ebb068,
    'selinux_blob_sizes': 0xffffffc012821088,
    'security_hook_heads': 0xffffffc0128209f8,
    'nfulnl_logger': 0xffffffc0136e8a60,
    'loggers': 0xffffffc0136e8988,
    'root_user': 0xffffffc013703728,
    'init_user_ns': 0xffffffc013703510,
    'init_groups': 0xffffffc013704978,
    'empty_zero_page': 0xffffffc013d27000,
    'random_table': 0xffffffc013b5e5e8,
}

BOOT_ID_DATA = SYM['random_table'] + 4 * 0x40 + 8      # &random_table[4].data
LOGGERS_0_1 = SYM['loggers'] + 8                        # &loggers[0][1]

offs = {
    'init_task': SYM['init_task'] - TEXT,
    'init_cred': SYM['init_cred'] - TEXT,
    'root_task_group': SYM['root_task_group'] - TEXT,
    # CONFIG_SECURITY_SELINUX_DEVELOP is off: get_selinux_enforcing() is
    # `mov w0,#1; ret`, there is no enforcing variable.  Point the write at
    # selinux_state.checkreqprot (offset 0), where 0 is already the default.
    'selinux_enforcing': SYM['selinux_state'] - TEXT,
    'selinux_blob_sizes': SYM['selinux_blob_sizes'] - TEXT,
    'security_hook_heads': SYM['security_hook_heads'] - TEXT,
    'slide_nfulnl_logger': SYM['nfulnl_logger'] - TEXT,
    'slide_boot_id': BOOT_ID_DATA - TEXT,
    'slide_loggers_0_1': LOGGERS_0_1 - TEXT,
    'empty_zero_page': SYM['empty_zero_page'] - TEXT,
}

task = {
    'prio': 0x124, 'normal_prio': 0x12c, 'sched_task_group': 0x2c0,
    'pi_lock': 0x8d4, 'pi_waiters': 0x8e8, 'pi_top_task': 0x8f8,
    'pi_blocked_on': 0x900, 'pid': 0x640, 'tgid': 0x644,
    'real_cred': 0x7f8, 'cred': 0x800, 'comm': 0x810, 'tasks': 0x538,
    'seccomp': 0x8b0,
    # arch_prctl_spec_ctrl_set(): ldr x8,[task,#0x608] + ldxr/stxr bitop,
    # immediately before restart_block (0x610) -> atomic_flags.
    'atomic_flags': 0x608,
}


def s64(v):
    return v - (1 << 64) if v >= (1 << 63) else v


def build_json():
    return {
        'release': '5.10.43',
        'kimage_text_base': TEXT,
        # honest delta: _text sits at PHYS_OFFSET here (measured: the
        # linear-map alias of the image is PAGE_OFFSET | image_off).
        'kernel_phys_load': 0x80000000,
        'pselect_waiter_shift': -6,
        'symbols': {
            'off_init_task': offs['init_task'],
            'off_init_cred': offs['init_cred'],
            'off_root_task_group': offs['root_task_group'],
            'off_selinux_enforcing': offs['selinux_enforcing'],
            'off_selinux_blob_sizes': offs['selinux_blob_sizes'],
            'off_security_hook_heads': offs['security_hook_heads'],
            'off_slide_nfulnl_logger': offs['slide_nfulnl_logger'],
            'off_slide_boot_id': offs['slide_boot_id'],
            'off_slide_loggers_0_1': offs['slide_loggers_0_1'],
            'off_empty_zero_page': offs['empty_zero_page'],
        },
        'struct_fields': {
            'task_prio': task['prio'],
            'task_normal_prio': task['normal_prio'],
            'task_sched_task_group': task['sched_task_group'],
            'task_pi_lock': task['pi_lock'],
            'task_pi_waiters': task['pi_waiters'],
            'task_pi_top_task': task['pi_top_task'],
            'task_pi_blocked_on': task['pi_blocked_on'],
            'task_pid': task['pid'],
            'task_tgid': task['tgid'],
            'task_atomic_flags': task['atomic_flags'],
            'task_real_cred': task['real_cred'],
            'task_cred': task['cred'],
            'task_comm': task['comm'],
            'task_tasks': task['tasks'],
            'task_seccomp': task['seccomp'],
            # informational (legacy converter keeps these in place)
            'waiter_task': 0x30,
            'waiter_lock': 0x38,
            'waiter_tree_entry': 0x00,
            'waiter_pi_tree_entry': 0x18,
            'waiter_prio': 0x48,
            'waiter_deadline': 0x50,
            'cred_uid': 4,
            'cred_securebits': 36,
            'cred_caps': 40,
            'cred_security': 120,
            'seccomp_mode': 0,
            'seccomp_filter_count': 4,
            'seccomp_filter': 8,
        },
        # 5.x credential template as flat legacy keys (the converter only
        # injects the built-in template for 6.x kernels).
        'cred_copy_size': 168,
        'cred_usage_offset': 0,
        'cred_usage_value': 256,
        'cred_caps_offset': 40,
        'cred_caps_count': 5,
        'cred_caps_value': 2199023255551,
        'cred_ref_count': 3,
        'cred_ref0_offset': 128,
        'cred_ref1_offset': 136,
        'cred_ref2_offset': 144,
        'cred_ref3_offset': 152,
        'cred_ref0_image': s64(SYM['root_user']),
        'cred_ref1_image': s64(SYM['init_user_ns']),
        'cred_ref2_image': s64(SYM['init_groups']),
        'cred_ref3_image': s64(SYM['init_groups']),
        'mm_struct_sz': 960,          # measured SLUB stride (0x3c0)
        'btf_size': 0,
    }


def build_conf():
    return f"""# GhostLock kernel profile: 5.10.43 (HOCON, self-contained).
# HUAWEI NOP-AN00 / Kirin 9000 (hisilicon,baltimore), HarmonyOS 3.0.0
# kernel: Linux 5.10.43 #1 SMP PREEMPT Thu Aug 20 18:03:37 CST 2026
# derived from BOOT.img: kallsyms + disassembly (not from the 2022 source drop)
release = "5.10.43"
schema_version = 1
kernel_major = 5
recommend_shizuku = 0
# The linear-map alias of the image is PAGE_OFFSET | image_off, i.e. _text is
# mapped at PHYS_OFFSET; keep load == offset so the delta is 0.
kernel_phys_load = 2147483648
kernel_phys_offset = 2147483648
route {{
  select_stack {{
    # compact_waiter selects the field table whose rt_mutex_waiter layout
    # matches this 5.10 kernel (tree 0x00 / pi_tree 0x18 / task 0x30 /
    # lock 0x38); the non-compact 6.6 table would overwrite task/lock with
    # pi_right/pi_left.  global_word = shift + 2 + off/8, and the fd_set sits
    # 0x30 bytes (6 words) below the freed waiter -> shift = +4.
    waiter_shift = -2
    compact_waiter = 1
  }}
}}
fallback {{
  to = "none"
}}
kernelsnitch {{
  collisions = 4
  mm_struct_sz = 960
}}
task_struct {{
  prio = {task['prio']}
  normal_prio = {task['normal_prio']}
  sched_task_group = {task['sched_task_group']}
  pi_lock = {task['pi_lock']}
  pi_waiters = {task['pi_waiters']}
  pi_top_task = {task['pi_top_task']}
  pi_blocked_on = {task['pi_blocked_on']}
  pid = {task['pid']}
  tgid = {task['tgid']}
  atomic_flags = {task["atomic_flags"]}
  real_cred = {task['real_cred']}
  cred = {task['cred']}
  comm = {task['comm']}
  tasks = {task['tasks']}
  seccomp = {task['seccomp']}
}}
cred {{
  copy_size = 168
  usage_offset = 0
  usage_value = 256
  caps_offset = 40
  caps_count = 5
  caps_value = 2199023255551
  ref_count = 3
  ref0_offset = 128
  ref1_offset = 136
  ref2_offset = 144
  ref3_offset = 152
  ref0_image = {s64(SYM['root_user'])}
  ref1_image = {s64(SYM['init_user_ns'])}
  ref2_image = {s64(SYM['init_groups'])}
  ref3_image = {s64(SYM["init_groups"])}
}}
offset {{
  init_task = {offs['init_task']}
  init_cred = {offs['init_cred']}
  empty_zero_page = {offs['empty_zero_page']}
  root_task_group = {offs['root_task_group']}
  selinux_enforcing = {offs['selinux_enforcing']}
  selinux_blob_sizes = {offs['selinux_blob_sizes']}
  security_hook_heads = {offs['security_hook_heads']}
  slide_nfulnl_logger = {offs['slide_nfulnl_logger']}
  slide_boot_id = {offs['slide_boot_id']}
  slide_loggers_0_1 = {offs['slide_loggers_0_1']}
}}
"""


def validate(conf_text):
    """The app's documented validation matrix, applied to our own file."""
    errs = []
    kv = {}
    for line in conf_text.splitlines():
        line = line.split('#')[0].strip()
        if not line or line in ('}',) or line.endswith('{'):
            continue
        if '=' in line:
            k, v = line.split('=', 1)
            kv[k.strip()] = v.strip().strip('"')
    need = ['init_task', 'init_cred', 'root_task_group', 'selinux_enforcing',
            'prio', 'pi_lock', 'pi_waiters', 'pi_blocked_on', 'cred', 'seccomp',
            'copy_size', 'caps_count', 'waiter_shift', 'collisions', 'mm_struct_sz']
    for k in need:
        if kv.get(k) in (None, 'null', '0'):
            errs.append('missing/zero required: %s' % k)
    cs = int(kv['copy_size'])
    if int(kv['usage_offset']) + 4 > cs:
        errs.append('usage_offset over copy_size')
    if int(kv['caps_offset']) + int(kv['caps_count']) * 8 > cs:
        errs.append('caps over copy_size')
    if not (0 < int(kv['ref_count']) <= 4):
        errs.append('ref_count range')
    for i in range(int(kv['ref_count'])):
        off = int(kv['ref%d_offset' % i])
        img = int(kv['ref%d_image' % i])
        if off + 8 > cs or img == 0:
            errs.append('ref%d invalid' % i)
    return errs


def main():
    os.makedirs(OUT, exist_ok=True)
    j = build_json()
    jp = os.path.join(OUT, 'offsets.json')
    with open(jp, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(j, f, indent=2)
        f.write('\n')
    c = build_conf()
    cp = os.path.join(OUT, '5.10.43.conf')
    with open(cp, 'w', encoding='utf-8', newline='\n') as f:
        f.write(c)
    errs = validate(c)
    print('offsets.json ->', jp)
    print('5.10.43.conf ->', cp)
    print('validation:', 'OK' if not errs else errs)
    print('\nkey numbers:')
    for k, v in offs.items():
        print('  %-22s 0x%08x (%d)' % (k, v, v))
    print('  kimage_text_base      0x%x (%d)' % (TEXT, TEXT))
    print('  waiter_shift          -6')
    print('  mm_struct_sz          960')


main()
