#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §71: the two external references, their HKIP findings, our bitmap
offsets, and the proven negative result (bitmap is ROWM)."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

# 第二部分：按外部参考重定向（第 71 轮起）

用户指定：停止 98260 路线，改按两篇外部资料重攻 43499 + HKIP。资料：

1. `Eknight-Eutopia/GhostLock-Huawei-HWWLZ` —— nova6（麒麟 990 / HarmonyOS 4.2 /
   **Linux 5.10.43**，与本案同内核）的 GhostLock 移植记录；
2. 京东獬豸 `CVE-2025-21479` 提权实录 —— GPU 固件漏洞换任意物理读写，
   并给出 **HKIP/RKP 机型的 data-only 打法**。

## §71.1 参考一：nova6 移植记录的关键内容

作者五步（dangling waiter → pselect 回收 → bootid slide → ashmem fops →
pipe_buffer physrw → root）**全部打通**，最后：

> 被 hkip 拦住了，跑完如果 install su daemon 会直接 panic。
> 不过由于 hkip 无法关闭，其保护了 selinux，无法关闭 selinux。

他们的 `src/hkip_gate.h` 里有一句直接印证我们 §60 的发现：

```c
/* File-backed handshake so uid-0 execve can run with task->pid
 * temporarily zeroed.  The exploit parent services requests.
 * Daemon forks must request their own window (new pid). */
```

⇒ **独立第二方也用了 `task->pid = 0` 绕过 HKIP**，而且指出一个我们没考虑到的坑：
**每个 fork 出来的新任务 pid 会变，必须重新置 0**（所以他们做了个文件握手，
让父进程按请求重置）。这直接解释了他们的 su daemon 为什么 panic。

他们的 `src/targets/huawei_wlz_5_10_43/target.h` 还给出两条硬信息：

```c
/*
 * hkip_check_xid_root / cap_vm_enough_memory / generic_permission:
 * ldr wN, [current, #1600] is task->pid ...  pid==0 is the idle skip;
 * do not zero it or do_exit panics.  Allowlist via hkip_uid_root_bits[pid].
 */
#define TASK_HKIP_XID_OFF 1600
#define HKIP_UID_ROOT_BITS_OFF 0x042b0000ULL
#define HKIP_GID_ROOT_BITS_OFF 0x042b1000ULL
```

以及关于 SELinux 的结论（这一条否掉了京东文章在本机的可用性）：

```c
/* # CONFIG_SECURITY_SELINUX_DEVELOP is not set.
 * get_selinux_enforcing is `mov w0,#1; ret`.  SELINUX_ENFORCING is
 * selinux_state; +0 is checkreqprot (already 0).  Writing it does
 * not drop Enforcing.  Dawnslab allow_unknown / class-map writes
 * hit HKIP-RO policy pages (pstore: write to read-only memory). */
```

⇒ **京东文的 `policydb->allow_unknown` / class-map 打法在华为 HKIP 上写不进去**
（那些策略页同样被 HKIP 置成只读）。所以"篡改 SELinux 策略库"这条路在本机不通。

## §71.2 参考二：京东文对 HKIP 的判断

> HarmonyOS 4.2 版中 HKIP 机制与 RKP 机制保护能力相当，其保护了代码段、只读数据段、
> 内核重要结构体等不被篡改。**但是对于应用程序页表缺乏保护**……
> 在 HarmonyOS NEXT 中……除了代码段、只读数据段以及内核页表存在 HKIP 保护外，
> **其余重要结构体并未被保护**。

它给的可行路径本质上是"**不碰受保护页**"：改用户页表（PTE）、改文件 page cache
（注入 init）、改 SELinux 策略数据。前两条都需要**任意物理读写**（它靠 GPU 固件拿到），
我们手上只有"任意内核虚拟地址 8 字节指针写"，够不着。

## §71.3 我们自己的新数据：HKIP 位图在本机确实存在，且**写不进去**

先用 kallsyms 把我们这台机器（NOP-AN00 / HarmonyOS 3.0.0 / 5.10.43）的位图找出来
（`_work/py/symlook.py`，编码需减 `0x20000000`）：

| 符号 | 本机 image off | nova6（参考） |
|---|---|---|
| `hkip_uid_root_bits` | **0x04370000** | 0x042b0000 |
| `hkip_gid_root_bits` | **0x04371000** | 0x042b1000 |
| `hkip_check_uid_root` | 0x022202fd0 → 0x02202fd0? （见 symlook） | — |
| `hkip_init_task` | 同上 | — |

两者**相差恰好 0x1000**、都在 `.bss`、都是
`ALIGN(PID_MAX_DEFAULT/8, PAGE_SIZE)` 一页 —— 与 `critdata.c` 的
`DEFINE_HKIP_BITS` 完全吻合，交叉验证了偏移计算是对的。

于是实现 `GLK_HKIP_ALLOW`：把 victim 的 pid 对应的位图字（`(pid/8) & ~7`）
用值写打成 `0xffffff8001234567`（**8 个字节全非零 ⇒ 该 64 位窗口全部置 1**，
victim 的位无论落在哪个字节都会被置上），uid/gid 两张表各一笔。

**实机结果：第一笔就 panic，而且是写权限错。**

```
Unable to handle ... Internal error: Oops: 9600004e [#1] PREEMPT SMP
pc : [<ffffffd711f820a0>] lr : [<ffffffd711623178>] pstate: 00400085
Call trace: rb_erase+0xa4 ← remove_waiter+0x364 ← rt_mutex_cleanup_proxy_lock+0xa0
```

`ESR=0x9600004e`：EC=0x25（DABT）、**WnR=1（写）**、DFSC=0x0E（**permission fault, level 3**）。

两条结论：

1. **HKIP 位图页是被 stage-2 保护成只读的（ROWM）**，EL1 直接写必然 fault ⇒
   参考里"Allowlist via `hkip_uid_root_bits[pid]`"这句**在本机不成立**
   （除非他们的 init 里 `hkip_register_bits()` 没注册成功）。
   置位只能走 `hkip_set_bit()` 的 HVC，而那条路只在 `commit_creds`/`hkip_init_task`
   里被内核自己调用。
2. 反过来说，这也**正面验证了写原语与地址学**：fault 的正是我们算出来的位图地址，
   说明 `*(T) = V` 那笔写确实执行到了目标页（否则不会写权限 fault）。

## §71.4 现在的真正障碍：gid 位

`hkip_check_xid_root()` = uid 检查 ?: gid 检查，两条都要过。而：

* **uid 位可以合法点亮**：`unshare(CLONE_NEWUSER)` 让 `cap_permitted` 变全域 ⇒
  `commit_creds` 里 `hkip_compute_uid_root` 为真 ⇒ HVC 置 uid 位（§60 实测不崩）✓
* **gid 位点不着**：`hkip_compute_gid_root` 需要 `gid/sgid/egid == 0`（全局）。
  userns 最多把自己映射成 kgid 2000；而任何一次 `commit_creds` 都会先过
  `prepare_creds()` 里的 `hkip_check_xid_root()`，而那时 creds 已经是 uid 0 / gid 0
  ⇒ gid 检查当场 SIGKILL（`fork` 也是同理，`copy_process` 先查 current）。

⇒ **唯一可能的缺口：让"cred 的 uid 为 0，但 gid/sgid/egid 都不为 0"**。
这样 `hkip_compute_gid_root` 为假、gid 检查通过，而 uid 位已经由 userns 点亮。
值得注意的是：我们的值写副作用恰好会改 `init_cred+8`（`gid|suid`），
一次写就能把 `gid` 与 `suid` 打成非零 —— 但 `sgid`(0x10) 与 `egid`(0x18) 仍是 0，
还需要两笔（`*+0x10`/`*+0x18`）才能把 gid-root 判定彻底变成 false。
**这是下一轮要验的具体假设。**

## §71.5 本轮产物

| 文件 | 内容 |
|---|---|
| `ghostlock-app/.../cve_2026_43499_backend.cpp` | `GLK_HKIP_ALLOW`（位图置位；已验证会 fault，保留作反例） |
| `_work/py/patch_hkip_allow.py` | 上述改动补丁 |
| `_work/dev/hkip_allow.sh` | 跑法 |
| `_work/pstore_hkipbits.txt` | 位图写失败那次 panic 的完整 ramoops |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
