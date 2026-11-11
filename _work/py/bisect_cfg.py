#!/usr/bin/env python3
"""Find which config symbol makes our task_struct layout differ from the
shipped kernel, by compiling a minimal offset probe with one symbol dropped."""
import os
import re
import subprocess
import sys

KDIR = r'E:\Kirin9000-43499\NOP-AN00-AN00P-AN01P_HarmonyOS3_0_0_opensource_tar\Code_Opensource\kernel'
WORK = r'E:\Kirin9000-43499\_work'
GEN = os.path.join(WORK, 'gen')
NDKBIN = os.path.join(WORK, r'android-ndk-r27c\toolchains\llvm\prebuilt\windows-x86_64\bin')
CLANG = os.path.join(NDKBIN, 'clang.exe')
OBJCOPY = os.path.join(NDKBIN, 'llvm-objcopy.exe')
AUTOCONF = os.path.join(GEN, 'generated', 'autoconf.h')

base_autoconf = open(AUTOCONF).read().splitlines()


def build(sym_off):
    lines = []
    for l in base_autoconf:
        if sym_off and re.match(r'^#define %s(_MODULE)? ' % re.escape(sym_off), l):
            continue
        lines.append(l)
    open(os.path.join(WORK, 'gen_bisect.h'), 'w', newline='\n').write('\n'.join(lines))
    src = r'''
#include <linux/kconfig.h>
#include <linux/types.h>
#include <linux/sched.h>
__attribute__((used, section(".vals")))
const unsigned int vals[] = {
  (unsigned int)offsetof(struct task_struct, cred),
  (unsigned int)sizeof(struct task_struct),
  (unsigned int)offsetof(struct task_struct, sched_task_group),
  (unsigned int)offsetof(struct task_struct, pid),
};
'''
    open(os.path.join(WORK, 'bisect.c'), 'w', newline='\n').write(src)
    cmd = [CLANG, '--target=aarch64-linux-gnu', '-nostdinc', '-O0', '-c',
           '-isystem', os.path.join(NDKBIN, '..', 'lib', 'clang', '18', 'include'),
           '-D__KERNEL__', '-D__BITS_PER_LONG=64', '-Wno-everything',
           '-include', os.path.join(WORK, 'gen_bisect.h'),
           '-I', GEN, '-I', os.path.join(KDIR, 'include'),
           '-I', os.path.join(KDIR, 'arch', 'arm64', 'include'),
           '-I', os.path.join(GEN, 'uapi'), '-I', os.path.join(KDIR, 'include', 'uapi'),
           '-I', os.path.join(KDIR, 'arch', 'arm64', 'include', 'uapi'),
           os.path.join(WORK, 'bisect.c'), '-o', os.path.join(WORK, 'bisect.o')]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        print('BUILD FAIL:')
        print(p.stderr[-2500:])
        return None
    subprocess.run([OBJCOPY, '--dump-section', '.vals=%s' % os.path.join(WORK, 'bisect.bin'),
                    os.path.join(WORK, 'bisect.o')], check=True, capture_output=True)
    raw = open(os.path.join(WORK, 'bisect.bin'), 'rb').read()
    return [int.from_bytes(raw[i:i + 4], 'little') for i in range(0, 16, 4)]


base = build(None)
print('baseline: cred=0x%x size=0x%x sched_task_group=0x%x pid=0x%x' % tuple(base))

cands = ['CONFIG_SCHEDSTATS', 'CONFIG_SCHED_INFO', 'CONFIG_UCLAMP_TASK', 'CONFIG_PSI',
         'CONFIG_CGROUP_SCHED', 'CONFIG_BLK_CGROUP', 'CONFIG_IO_URING', 'CONFIG_KCSAN',
         'CONFIG_TASK_DELAY_ACCT', 'CONFIG_TASK_XACCT', 'CONFIG_TASK_IO_ACCOUNTING',
         'CONFIG_AUDITSYSCALL', 'CONFIG_KEYS', 'CONFIG_SECCOMP', 'CONFIG_HOTPLUG_CPU',
         'CONFIG_BLK_DEV_IO_TRACE', 'CONFIG_UPROBES', 'CONFIG_LIVEPATCH', 'CONFIG_CGROUPS',
         'CONFIG_CPUSETS', 'CONFIG_NUMA_BALANCING', 'CONFIG_SMP', 'CONFIG_SECURITY',
         'CONFIG_THREAD_INFO_IN_TASK', 'CONFIG_FUNCTION_TRACER', 'CONFIG_TRACING',
         'CONFIG_FAIR_GROUP_SCHED', 'CONFIG_RT_GROUP_SCHED', 'CONFIG_DEBUG_STACK_USAGE',
         'CONFIG_ARCH_HAS_SCALED_CPUTIME', 'CONFIG_NO_HZ_FULL', 'CONFIG_VIRT_CPU_ACCOUNTING_GEN',
         'CONFIG_PREEMPT', 'CONFIG_SCHED_CORE', 'CONFIG_MMU', 'CONFIG_CPUMASK_OFFSTACK',
         'CONFIG_DETECT_HUNG_TASK', 'CONFIG_RT_MUTEXES', 'CONFIG_POSIX_TIMERS', 'CONFIG_SIGNALFD']
for c in cands:
    r = build(c)
    if r is None:
        print('%-34s build fail' % c)
        continue
    print('%-34s cred=0x%x size=0x%x stg=0x%x pid=0x%x %s' % (
        c, r[0], r[1], r[2], r[3], '<-- MATCH' if r[0] == 0x800 else ''))
