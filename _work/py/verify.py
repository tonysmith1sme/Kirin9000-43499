import json, struct

TEXT = 0xffffffc010000000
IMG = r'E:\Kirin9000-43499\BASE整理\boot_unpacked\BOOT\kernel_Image'
data = open(IMG, 'rb').read()
syms = json.load(open(r'E:\Kirin9000-43499\_work\out\kallsyms.json'))['syms']
off = json.load(open(r'E:\Kirin9000-43499\_work\out\offsets.json'))


def rd(addr, n=8):
    fo = addr - TEXT
    return data[fo:fo + n]


def u64(addr):
    return struct.unpack('<Q', rd(addr, 8))[0]


def u32(addr):
    return struct.unpack('<I', rd(addr, 4))[0]


def s(addr, n=32):
    return rd(addr, n).split(b'\0')[0].decode('latin1')


def S(name, i=0):
    return syms[name][i]


it = S('init_task')
ic = S('init_cred')
rtg = S('root_task_group')
print('init_task 0x%x init_cred 0x%x root_task_group 0x%x' % (it, ic, rtg))
print('init_task.comm @+0x%x = %r' % (off['task_comm'], s(it + off['task_comm'], 16)))
print('init_task.pid @+0x%x = %d' % (off['task_pid'], u32(it + off['task_pid'])))
print('init_task.tgid @+0x%x = %d' % (off['task_tgid'], u32(it + off['task_tgid'])))
print('init_task.tasks @+0x%x next=0x%x prev=0x%x (want self+0x%x = 0x%x)' % (
    off['task_tasks'], u64(it + off['task_tasks']), u64(it + off['task_tasks'] + 8),
    off['task_tasks'], it + off['task_tasks']))
print('init_task.cred @+0x%x = 0x%x (init_cred)' % (off['task_cred'], u64(it + off['task_cred'])))
print('init_task.real_cred @+0x%x = 0x%x' % (off['task_real_cred'], u64(it + off['task_real_cred'])))
print('init_task.sched_task_group @+0x%x = 0x%x' % (off['task_sched_task_group'], u64(it + off['task_sched_task_group'])))
print('init_task.usage @+0x%x = 0x%x' % (off['task_usage'], u32(it + off['task_usage'])))
print('init_task.prio @+0x%x = %d normal_prio @+0x%x = %d' % (
    off['task_prio'], u32(it + off['task_prio']) & 0xff,
    off['task_normal_prio'], u32(it + off['task_normal_prio']) & 0xff))
print('init_task.pi_waiters @+0x%x rb_node=0x%x leftmost=0x%x' % (
    off['task_pi_waiters'], u64(it + off['task_pi_waiters']), u64(it + off['task_pi_waiters'] + 8)))
print('init_task.pi_lock @0x%x raw=%d' % (off['task_pi_lock'], u32(it + off['task_pi_lock'])))
print('init_task.seccomp @+0x%x mode=%d count=%d filter=0x%x' % (
    off['task_seccomp'], u32(it + off['task_seccomp'] + off['seccomp_mode']),
    u32(it + off['task_seccomp'] + off['seccomp_filter_count']),
    u64(it + off['task_seccomp'] + off['seccomp_filter'])))
print('init_cred.uid=%d securebits=0x%x caps[0]=0x%x security=0x%x' % (
    u32(ic + off['cred_uid']), u32(ic + off['cred_securebits']),
    u64(ic + off['cred_caps']), u64(ic + off['cred_security'])))

print('\n--- ashmem')
fa = S('ashmem_fops')
misc = S('ashmem_misc')
print('ashmem_fops 0x%x ashmem_misc 0x%x  misc.fops(+0x%x) = 0x%x' % (
    fa, misc, off['miscdevice_fops'], u64(misc + off['miscdevice_fops'])))
for n in ('llseek', 'read', 'write', 'read_iter', 'write_iter', 'ioctl', 'compat_ioctl',
          'mmap', 'open', 'release', 'splice_read', 'show_fdinfo'):
    print('  %-14s +0x%03x = 0x%x' % (n, off['fops_' + n if n != 'ioctl' else 'fops_ioctl'],
                                       u64(fa + off['fops_' + n if n != 'ioctl' else 'fops_ioctl'])))

print('\n--- loggers table')
lg = S('loggers')
for i in range(8):
    v = u64(lg + 8 * i)
    print('  loggers[%d] = 0x%x' % (i, v))
print('  nfulnl_logger = 0x%x' % S('nfulnl_logger'))

print('\n--- random_table / boot_id sysctl')
rt = syms.get('random_table')
print('random_table =', hex(rt[0]) if rt else 'MISSING')
print('sysctl_bootid = 0x%x' % S('sysctl_bootid'))
if rt:
    base = rt[0]
    for e in range(40):
        ent = base + e * 0x40
        namep = u64(ent)
        if not (0xffffffc010000000 <= namep < 0xffffffc015000000):
            continue
        nm = s(namep, 24)
        dptr = u64(ent + 8)
        if nm in ('boot_id', 'uuid', 'entropy_avail', 'poolsize'):
            print('  entry[%d] name=%-10s .data=0x%x maxlen=%d mode=0o%o handler=0x%x' % (
                e, nm, dptr, u32i(ent + 16) if False else struct.unpack('<I', rd(ent + 16, 4))[0],
                struct.unpack('<H', rd(ent + 20, 2))[0] if False else 0,
                u64(ent + 32)))

print('\n--- kmalloc_caches')
kc = S('kmalloc_caches')
for t in range(4):
    row = [u64(kc + (t * 14 + i) * 8) for i in range(14)]
    print('  type %d: idx10=0x%x idx11=0x%x' % (t, row[10], row[11]))

print('\n--- selinux')
print('selinux_blob_sizes 0x%x lbs_cred=%d lbs_file=%d lbs_task=%d' % (
    S('selinux_blob_sizes'), u32(S('selinux_blob_sizes')),
    u32(S('selinux_blob_sizes') + 4), u32(S('selinux_blob_sizes') + 24)))
print('security_hook_heads 0x%x' % S('security_hook_heads'))
print('anon_pipe_buf_ops 0x%x' % S('anon_pipe_buf_ops'))

print('\n--- memstart_addr / kimage_vaddr values in image')
print('memstart_addr* = 0x%x' % u64(S('memstart_addr')))
print('kimage_vaddr*  = 0x%x' % u64(S('kimage_vaddr')))
