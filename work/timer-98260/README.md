# CVE-2026-98260 → 8 字节 NULL 写（NOP-AN00 / Kirin 9000 / 5.10.43）

本目录是 43499 路线（futex-PI 陈旧 waiter → `rt_mutex_adjust_prio_chain` →
`rb_erase`）在 NOP-AN00 上被本机厂商代码堵死后的**替代写原语**实现。

选 98260 的理由：同样是 `rb_erase()` 作用于被 UAF 的对象，但**擦除点在
`release_task()` 里**（`__exit_signal` → `posix_cpu_timers_exit` →
`cleanup_timerqueue` → `timerqueue_del`），完全不经过 rt-mutex / 华为打过补丁的
`CONFIG_HW_FUTEX_PI` 路径；而且擦除时机由我们控制（受害者是我们**不 reap** 的
僵尸）。

---

## 1. 已实测确认的事实（不要再回归）

### 1.1 设备

| 项 | 值 | 来源 |
|---|---|---|
| 内核 | `Linux 5.10.43 #1 SMP PREEMPT`，8 核，4K 页 | `/proc/version` |
| VA_BITS | 39 | 镜像头 / 布局 |
| 链接 `_text` | `0xffffffc010000000` | kallsyms.json |
| `.text` | `[+0x1000, +0x2820000]` | `_stext` / `_etext` |
| **`perf_event_paranoid`** | **`-1`** | `/proc/sys/kernel/perf_event_paranoid` |
| `/proc/slabinfo` | **世界可读** | 实测 |
| `/proc/sys/kernel/random/boot_id` | 世界可读（`-r--r--r--`） | 实测 |
| `/proc/kallsyms` | 打不开（mode 限制，不是 kptr_restrict） | 实测 |
| `dmesg` / `klogctl` | EPERM：华为**把 `dmesg_restrict` 判断删掉了**，只剩 `capable(CAP_SYSLOG/SYS_ADMIN)`；`/dev/kmsg` 0600 root | 源码 + 实测 |
| tracefs | `tracing_on`/`buffer_size_kb`/`trace_marker` 0666；`set_event`/`current_tracer`/`events/*/enable` 全部拒绝 | 实测 |
| SELinux | `Enforcing`，`get_selinux_enforcing()` 被钉成常量 1 | 反汇编 |
| CONFIG | `HAVE_HW_BREAKPOINT=y`、`HAVE_PERF_REGS=y`、`HAS_IMMUTABLE_SYSCALLS`… 详见 `_work/out/kernel.config` | 配置 |

### 1.2 KASLR slide：**已解决（无需 root）**

`perf_event_paranoid == -1` 意味着内核只读软件事件
（`PERF_COUNT_SW_CPU_CLOCK`, `exclude_user=1`）+ `PERF_SAMPLE_IP`
会直接给出**未签名**的 `regs->pc`（PAC 只签栈上的 LR，不签寄存器）。
收集 512 个 PC 后：

* 所有 PC 必在 `.text` 内 ⇒ `slide ∈ [max(pc)-_etext, min(pc)-_stext]`，
  实测窗口只有 **128 KiB**；
* 窗口内让**全部** PC 都落在已知符号（≤0x2000 偏移）内的 slide 唯一。

工具：`_work/dev/perfips.c`（采样器）+ `_work/py/get_slide.py`（求解）。
本 boot 解出 `slide = 0x2738880000`（64 KiB 对齐），
`text = 0xffffffe748880000`；热 PC 解析为 `el0_svc_common+0x30`、
`do_task_stat+0x520`、`avc_lookup+0x48`、`seq_put_decimal_ull_width+0xac`、
`kmem_cache_alloc/free`、`dput`、`lockref_get_not_dead`……与
`open("/proc/self/stat")` 的调用栈完全吻合 ⇒ **slide 可信**。
每次重启都会变，必须重解（这就是这台机器的"profile"）。

### 1.3 `posix_timers_cache` 几何（免 ftrace）

`/proc/slabinfo` 直接给：

```
posix_timers_cache  <active> <num> 280 29 2
```

⇒ `sizeof(struct k_itimer) = 280 = 0x118`，**29 objs/slab，order-1（8 KiB）**，
对象位于 `slab_base + k*0x118`（slab_base 8K 对齐）。
`SLAB_FREELIST_RANDOM=y`，所以**不能**假设受害者落在哪个 k。

镜像反汇编交叉验证（`posix_cpu_timer_create` / `posix_cpu_timer_del` /
`posix_cpu_timers_exit` @`0xffffffc01021b314`）：

| 字段 | 偏移 | 证据 |
|---|---|---|
| `it.cpu.node` | **+0x78** | `add x10,x0,#0x78; str x10,[x0,#0x78]`（RB_CLEAR_NODE） |
| `cpu_timer.head` | **+0x98** = node+0x20 | `str xzr,[x19,#0x98]` / 清除循环里 `str xzr,[x20,#0x20]` |
| `cpu_timer.pid` | +0xa0 | `str x8,[x0,#0xa0]` |
| `cpu_timer.firing` | +0xb8 | `ldr w8,[x19,#0xb8]` |
| `task->posix_cputimers` | **+0x7a0** | `add x21,x19,#0x7a8` = `&bases[0].tqhead` |
| `bases[i].tqhead.rb_leftmost` | `0x7a0+8+0x18*i+8` = **0x7b0 / 0x7c8 / 0x7e0** | 三个 base 的循环各用一次 |

### 1.4 写原语（代数已离线穷举验证）

`cleanup_timerqueue()` 对每个 base 展开成：

```
while ((node = head->rb_leftmost)) {
    if (node->pc == node) brk #0x800            // WARN_ON_ONCE
    if (head->rb_leftmost == node)
        head->rb_leftmost = rb_next(node);
    rb_erase(node, head);                      // 外调 @0xffffffc010b01ffc
    node->pc = node;                           // RB_CLEAR_NODE
    ((struct cpu_timer *)node)->head = NULL;    // node+0x20
}
```

`rb_erase()` 在 `rb_right == 0 && rb_left != 0` 时走 "child is rb_left" 分支：

```
tmp->__rb_parent_color = node->__rb_parent_color;   // ***(u64*)T = pc***
__rb_change_child(node, tmp, pc & ~3, head);
```

于是伪节点只要三个 qword：

| 字段 | 值 | 作用 |
|---|---|---|
| `node+0x00` | **0** | pc 红/父空：不触发 WARN，`rb_next()` 返回 NULL ⇒ 清理循环立刻结束，无失控遍历 |
| `node+0x08` | **0** | 进入上面那条擦除分支 |
| `node+0x10` | **T** | 被 `rb_erase()` 解引用：写入 8 字节 `pc`(=0) |

⇒ **任意内核地址 8 字节 NULL 写**，唯一副作用是往 `head->rb_node`（受害者自己
正在死的 task_struct）写一次 T。

**payload 与 slot 无关**：4 KiB 页全零，只在 29 个 slot 各自的
`(node+0x10) & 0xFFF` 位置放 T。因此

* 无论 `SLAB_FREELIST_RANDOM` 把受害者放在哪个 k、无论它落在 slab 的哪一半，
  都正确；
* 三个字段之间不会互相踩（`0x118*d ≡ 8|16 (mod 0x1000)` 在 d∈[0,28] 无解）；
* **猜错 = 无害**：落点全零 ⇒ pc=0 ⇒ parent=NULL ⇒ 只写 `head->rb_node`，
  不崩不写目标。

穷举验证：`work/timer-98260/payload_model.py` 对 29 个 slot 逐一重放内核侧
`timerqueue_del/rb_erase/rb_next`，全部 `writes=1, value=0, stray=0`。

### 1.5 触发器：本机**确定性命中**

`t98260 --dry` 在本机 3/3 命中（`zombie held (killed)`），要点：

* 非 leader 线程 B 上 `timer_create(CLOCK_THREAD_CPUTIME_ID)` + `timer_settime`
  → 节点入 `B->posix_cputimers.bases[SCHED]`（**bases[2]**，`it_clock` 被改写成
  per-thread SCHED）；
* B `execve("/proc/self/exe")` → `de_thread()`：先 `zap_other_threads`，等老
  leader 变僵尸，再 `exchange_tids()` + `transfer_pid()` + `release_task(leader)`；
* **killer 线程靠 `tgkill(tgid, etid, 0)` 变 ESRCH 来判定"已过 exchange_tids"**
  （这是唯一可靠的用户态信号），随即 `tgkill(tgid,tgid,SIGKILL)`；
* B 在 `exec_mmap()` 的 `mmap_read_lock_killable()` 拿到 -EINTR → `do_exit()`：
  - `group_dead` 为真 ⇒ `exit_itimers()` → `posix_cpu_timer_del()` 里
    `pid_task(it.cpu.pid)` 返回 NULL（pid 已随老 leader 被 unhash）⇒ **节点不出队**
    直接 `release_posix_timer()` → `call_rcu(k_itimer_rcu_free)`；
  - 此后 B 是 leader，`autoreap = thread_group_empty() && do_notify_parent()`
    为假 ⇒ **留在僵尸态，等我们 reap**；
* 我们 **`waitid(..., WEXITED|WNOWAIT)` 先看僵尸但不回收**，这段窗口内做
  drain + spray，最后 `waitpid()` → `release_task(B)` → 擦除发生。

锁竞争实测：40000 个 VMA 碎片化区间上 `mprotect()` 单次持写锁
**44–130 ms**，所以 exec 必然阻塞在可中断读锁上（日志里
`[locker] mprotect(163840000)=0 ... in 48123us`）。

---

## 2. 当前卡点：页回收（唯一未打通的一环）

### 2.0 本轮新增的三条硬证据（都已实测，别再重复）

**(a) 失败路径确实跳过定时器清理 —— 漏洞前提成立。**
本机 `fs/exec.c:1282` 起：

```c
	retval = exec_mmap(bprm->mm);
	if (retval)
		goto out;                 /* <- 我们走这里：不清理定时器 */

	bprm->mm = NULL;
#ifdef CONFIG_POSIX_TIMERS
	spin_lock_irq(&me->sighand->siglock);
	posix_cpu_timers_exit(me);        /* 修复补丁就是把它挪到 de_thread 之后 */
	spin_unlock_irq(&me->sighand->siglock);
	exit_itimers(me->signal);
	flush_itimer_signals();
#endif
```

`exec_mmap` 被 SIGKILL 打断 → `goto out` → 节点留在 `B->posix_cputimers` 里，
k_itimer 由 `do_exit`（`group_dead` 为真）里的 `exit_itimers` 经 `call_rcu` 释放，
擦除发生在 `release_task(B)` 里。**与 CVE 描述逐字一致。**

**(b) 计时器确实被释放了（不是泄漏）。** `--dry` 连跑 30 轮、`--prefill 0`，
`posix_timers_cache` 的 `num_objs` 2117 → 2030（无逐轮增长）⇒
`exit_itimers` → `release_posix_timer` → `call_rcu` 链是通的。

**(c) 毒化实验：擦除从未触及我们控制的任何内存。**
`--poison` 把 payload 里除 29 个网格位外的每 8 字节都填
`0xdead000000001000`（非规范地址）。若槽位相位不对，`rb_erase` 会解引用毒值 →
必然 fault。实测一轮：**10560 个毒化 8K skb 对象 + 1100 个 anon 页**，内核既不崩、
oracle 也不变。⇒ 页回收没成功，不是"相位错了"。

### 2.1 为什么 anon 页永远拿不到这个块（已修正的方向）
SLUB 把丢弃的 order-1 slab 还给 buddy 的 **order-1 空闲链表**，而
`__rmqueue()` 从请求阶开始**向上**找：只要有 order-0 空闲页，4 KiB 的匿名页缺页
就永远不会去切 order-1 块。本机常驻 ~280 MB order-0 空闲，所以 anon spray
在原理上就不可能拿到它。

现在改用 **排队未读的 AF_UNIX SOCK_DGRAM**：`__alloc_skb()` 走
`kmalloc_reserve(len + SKB_DATA_ALIGN(sizeof(skb_shared_info)))`，`len = 7872`
时刚好 8192 → **kmalloc-8k cache，slab 是 order-1 且 1 obj/slab**，
用户数据落在对象 offset 0，且 datagram 排队期间对象一直属于我们。
`new_slab()` → `alloc_pages(order 1)` 才会去拿 buddy 的 order-1 链表。
实测每轮可稳定累积 10000+ 个 7.5 MiB 级的 8K 对象。

**仍未命中**：说明那个 slab 在擦除发生时并没有作为空闲页出现在 buddy 的
order-1 链表上。剩下三个候选原因（按可能性）：

1. **`cpu_partial` 冻结**：本 cache `kmem_cache_has_cpu_partial()` 为真，
   size class 280 对应 `s->cpu_partial = 13` 个对象。一个 slab 若在
   **活跃态**下变空（正是 victim 所在的那块：我们先 free prefill、再让
   victim 的 call_rcu 落地），`deactivate_slab()` 会把它挂到 CPU5 的
   `c->partial`（frozen），而不是走 `__slab_free` 的
   `!new.inuse && nr_partial >= min_partial → discard_slab` 分支。
   冻结 slab 要等 `put_cpu_partial()` 的对象数超过 13 才 `unfreeze_partials`，
   而那时它已经变回 node partial —— 只被"下一次 free"评估一次。
2. 受害者 slab 里混进了别人的 timer（设备上约 1800 个系统 timer 在 churn）。
   已用"prefill 紧跟 arm"把窗口压到微秒级（见 §1.5），但不能完全排除。
3. slab 变空时 `nr_partial < min_partial(5)`，于是被挂到 partial 链表而不是丢弃。
   已试过 `--refill`（先填满再释放）去激活，未见效，但 refill 本身的释放也是
   `call_rcu` 延迟的，时序没对齐。

### 2.1.1 针对 (1) 的具体打法（下一步先做这个）

不要在**活跃** slab 上让 victim 变空，而要先把那块 slab **推离活跃态**再让它变空：

1. prefill 到"当前活跃 slab 只剩 1 个空位"（用 slabinfo 的 slab 计数做反馈：
   每新增一个 slab 就说明活跃 slab 换了，回退 28 个即可近似对齐）；
2. victim 落到那个 slab → 该 slab 变为 **满**（inuse == 29）→ 下一次分配
   （随便一个新 timer）触发 `deactivate_slab()`，满 slab 进 full list，活跃态转走；
3. 这时再 free 该 slab 的 29 个对象（28 个我们的 + victim 的 RCU）→
   inuse 一路降到 0，走的是 `__slab_free` 的 discard 分支 ✓；
4. 全程注意：**我们的 free 也是 `call_rcu` 延迟的**，所以"等 RCU 落地"要用
   可观测的判据（slabinfo 的 slabs 数下降）而不是固定 sleep。


### 2.1.2 介质普查结果（本机实测，重要修正）

"用一个 order-1 的、内容全由我们控制的 cache 去接这个页"这条路，本机基本被堵死。
先修正一个我自己的错误假设：**`kmalloc-8k` 的 slab 不是 order-1**。slabinfo 里
`kmalloc-8k 8192 4 8` = 4 obj × 8192 = 32768 = 8 页 → **order-3**。同理
`kmalloc-4k`(8×4k)、`kmalloc-2k`(16×2k)、`kmalloc-1k`(32×1k)、`kmalloc-512`
(32×512, 4 页 = **order-2**) 全都不是 order-1。**`kmalloc-256` 是唯一 order-1 的
通用 kmalloc（32 × 256 = 8192 = 2 页）**。

设备上 pagesperslab == 2（即 order-1）的 cache 全表（`/proc/slabinfo` 实测）：
`f2fs_xattr_entry-259:63`(208/39)、`fscrypt_info`(248/33)、`tw_sock_TCPv6`、
`nf_conntrack`、`ashmem_area_cache`(312/26)、`posix_timers_cache`(280/29)、
`dquot`(256/32)、`skbuff_head_cache`(320/25)、`file_lock_cache`(232/35)、
`taskstats`、`filp`(320/25)、`pool_workqueue`、`task_group`、`dma-kmalloc-256`、
`kmalloc-rcl-256`、**`kmalloc-256`**、`kmem_cache`。

可达性/可控性逐项实测：

| 介质 | 结果 |
|---|---|
| af_unix datagram (`kmalloc-8k`) | 5120 个 datagram 排队后 **kmalloc-8k 计数一动不动** ⇒ 根本没进这个 cache；且它是 order-3 |
| SysV `msgget`（→`kmalloc-256`，经典手法） | **ENOSYS：本内核没编译 CONFIG_SYSVIPC** |
| `add_key`（→`kmalloc-256`） | EACCES（SELinux） |
| `setxattr` 32…1000 B | 全部成功、**但相关 slab 计数不动**（f2fs 把值写进 inode/磁盘，不走这些 cache）；8144 B 时 E2BIG |
| `ashmem_area_cache`（order-1，312B，name 80B 可控） | 可用，但可控窗口只有对象前 80 字节，29 个槽位里只有极少数三个字段同时落进去 |
| `filp` / `skbuff_head` / `dquot` / `pool_workqueue` … | order-1 但内容由内核控制 |

`work/timer-98260/msg256_safety.py` 给出了"用 `kmalloc-256`（`msg_msg`，数据在
+0x30）"时的槽位安全图：**21/29 槽位安全，8/29 会踩到 `m_list`/`m_ts`/`security`
等不可控字段 ⇒ 单次 ~28% panic 风险**。也就是说即使换成 kmalloc-256，也需要
能知道 victim 落在哪个槽位才能稳。

**结论**：回收这条路的瓶颈已经从"介质选错"变成"**没有全窗可控的 order-1 介质**"。
剩下两条可行路线：

1. **要求一个 slot 泄漏**（知道 victim 的 k 和所在半页）→ 就能用
   `ashmem_area_cache` 的 80 字节窗口或 `kmalloc-256` 的 21 个安全槽位，
   甚至用 `--poison` 反推。泄漏手段见 §3。
2. **强制 order-0 枯竭**，让 4 KiB 缺页去切 order-1 块：本机常驻 ~280 MB order-0
   空闲，要吃掉大半才行，且可能被 lmkd 杀进程——风险高但不需要任何介质。



* 触发器确定性命中、exec 未提前失败（`execve returned` 分支从不触发）；
* `free_prefill()` 之后 `posix_timers_cache` 的 slab 数从 163 掉到 61，
  即约 **100 个 order-1 slab 确实还给了 buddy**（`/proc/slabinfo` 直接可见）；
* 每轮 spray 18000–20646 个 anon 页（72–80 MB），分 30 段、每段 20 ms 连续喷，
  且**与 drain 同 CPU（CPU 5）**，尽量吃掉 pcp 里刚释放的页；
* 试过 refill 去激活活跃 slab（先填满再释放）、`--norefill`、不同 prefill
  (512/2048/3000)、rcu 等待 60/200/300/400 ms。

结果：**目标从未被写**，而把目标设成 `addr:0x1`（必崩）也**不崩** ⇒
擦除确实从未落到我们的页上。

结论性判断：受害者的 `k_itimer` 所在 slab **没有成为"空且被丢弃"的页**。最可能
的两个原因（按可能性排序）：

1. **RCU 时序**：`k_itimer_rcu_free()` 与我们的 `free_prefill()` 谁先谁后不确定；
   SLUB 只在**某次 free 让 inuse 降到 0 的那一刻**丢弃 slab。若受害者的对象在
   我们 drain 时还没真正 `kmem_cache_free`，它那个 slab 的 inuse 仍是 1，
   之后那次 RCU free 虽然是 0，但 slab 已被挂到 partial/`cpu_partial` 上，
   在 `cpu_partial`（本 size class 为 **13 个对象**）被顶掉之前不会再评估丢弃。
2. **同 slab 里的外来对象**：设备上另有约 1500 个系统 POSIX timer 在频繁
   churn，受害者那个 slab 只要混进一个别人的对象，就永远不空。

要收口，需要**能看见受害者地址**（SamTimer 靠 ftrace `kmem` 记录拿到 V，
本机 tracefs 被封）。可行方向见 §3。

---

## 3. 下一步（按性价比排序）

1. **把"空 slab 一定被丢弃"变成确定事件**：在 spray *之前*，用一个 pinned 到同
   CPU 的线程做 `nr_partial` 灌水——先制造 ≥6 个只含 1 个存活对象的 partial slab
   （这样 `nr_partial >= min_partial`），再释放受害 slab 剩下的对象；关键是让
   **受害 slab 变空的那一次 free 发生在 nr_partial 已经足够大之后**。
   目前的 `free_prefill()` 是按创建序 free 的，理论上满足，但 refill 的 RCU 延迟
   把顺序打乱了，需要把它改成"先等 refill 的 RCU 回调落地，再 free prefill"。
2. **验证受害者 slab 是不是我们的**：给 prefill 用满一个整 slab 的边界
   （`prefill ≡ 0 mod 29` 之后单独再建 victim），或者干脆把 victim 用
   `--prefill 28` 制造"victim 独占一个新 slab 的其余空位"的布局。
3. **换 1:1 介质**（已备好 skb 路）：确认 skb 对象的 `skb->data` 偏移在某些
   路径上不是 0（例如 `SO_SNDBUF` 之外走 frag 时），必要时用
   `--poison` 对偏移做一次扫描标定。
4. **拿通用写 oracle**：修 `_work/dev/bpaddr.c`（`PERF_TYPE_BREAKPOINT` 目前
   EINVAL）。`CONFIG_HAVE_HW_BREAKPOINT=y` + `paranoid=-1`，理论上能给任意内核地址
   装 W 断点做命中计数；届时"写是否落地"就有直接读数，不必再靠 boot_id。
5. 打通后：`pc = 节点自身地址`（self-parent）→ 写内核指针 → `task->cred = 我们
   控制的页`，伪 cred 需要的 `init_user_ns`/`root_user`/`init_groups` offset 已在
   `targets.h`，slide 已知。

## 3.1 试过且无效的路子（省得重走）

| 尝试 | 结果 |
|---|---|
| anon 页 spray（6144 / 16384 / 20000 / 20646 页，分 30 段连续喷） | 无效（原理上就够不着 order-1 链表） |
| 与 drain 同 CPU（CPU 5）喷 anon 页 | 无效 |
| `--refill`：填满活跃 slab 再释放以触发 discard | 无效（refill 的 free 也是 RCU 延迟） |
| `--norefill` | 无效 |
| rcu 等待 60 / 200 / 300 / 400 ms | 无效 |
| prefill 512 / 2048 / 3000 | 无效 |
| `setxattr(user.*, 8144)` | fs 上限：E2BIG |
| `add_key("user", 8168)` | SELinux：EACCES |
| `io_uring_setup(128)`（SQE 数组正好 `__get_free_pages(order 1)` 且可写） | 内核未编译 io_uring：ENOSYS |
| `bpf(BPF_MAP_CREATE, value=8000)`（`bpf_map_area_alloc` → kmalloc-8k） | EPERM |
| 目标设 `addr:0x1`（必崩地址）验证擦除是否落地 | 不崩 |


---

## 4. 文件

```
work/timer-98260/
├── src/timer98260.c        触发器 + drain/spray + 写原语（约 800 行）
├── src/targets.h           全部 offset（含 cred/task 布局，供伪 cred 用）
├── build_t98260.py         NDK 构建脚本
├── payload_model.py        内核侧 rb_erase 重放，穷举 29 个 slot
└── README.md               本文

_work/dev/perfips.c         PERF_SAMPLE_IP 采样器（slide 用）
_work/dev/bpaddr.c          硬件断点探针（待修）
_work/py/get_slide.py       采样+求解 slide（自动跑 adb）
_work/py/solve_slide*.py    求解过程的历史版本
```


## 4. 路线 ①（原地复用复现）实测结论

不依赖页回收：victim 的 `k_itimer` 经 `call_rcu` free 后槽位回到
`posix_timers_cache` 的 freelist，紧接着新建的 `CLOCK_THREAD_CPUTIME_ID` 定时器
（LIFO）大概率落在同一槽位并 arm，于是陈旧指针的 `timerqueue_del()` 擦的是
**另一个树里的活节点**；`cleanup_timerqueue()` 还会对它做
`node->pc = node` 与 `((struct cpu_timer *)node)->head = NULL`。

`--demo-reuse` 实现：触发 → `waitid(WNOWAIT)` 扣僵尸 → 等 250 ms（RCU 回落）→
同一 CPU 上建 N 个各带唯一 `sival_int` 的线程 CPU 定时器（3 ms CPU 到期）→
reap（擦除发生）→ **再往同一 tqhead 插入一个新节点**（判据）→ 数信号。

实测（8 个定时器 × 多轮）：

```
round0: post-erase insert returned rc=0 errno=0 -> insert OK, no structural damage
round0: signals total=8 missing=0 duplicated=0
设备存活，退出时内核走完该 tqhead 也没有 WARN
```

**结论：这条路上"擦除真的发生"与"擦除没发生"仍然不可区分。**
按代码路径推演，这种破坏是**良性**的：

- `ctmr->head = NULL` 只让到期路径跳过 `cpu_timer_dequeue`，而
  `posix_timer_queue_signal` 照样投递 ⇒ 信号一个不少；
- `node->pc = node`（RB_CLEAR_NODE）后节点仍是 `rb_root`，但它的
  `rb_left/rb_right` 仍是 0 ⇒ 后续 `timerqueue_add` 只是把新节点挂在它下面，
  **不会成环**，因此既不 hang 也不 BUG。

要拿到用户态可见的判据，必须让那个节点**同时是某人的孩子**（即它的 pc 指向
树内另一个节点）——只有在复用定时器不是树根时才会发生。可尝试：
让复用线程先建 **1 个** 长到期定时器再建 victim 的接替者，使被复用的节点成为
非根节点；或在擦除后立刻 `timer_settime` 同一定时器让 `timerqueue_del` 对
`RB_EMPTY_NODE` 触发 `WARN_ON_ONCE`（需 `panic_on_warn=1` 才可见）。

**这一轮没有拿到确定性证据，但把"良性破坏"这个结论坐实了**，也就说明：
用 98260 在这台机器上要拿到*可观测效果*，仍然卡在同一件事——
没有内核日志面，也没有可控的 order-1 介质。

## 5. 复现步骤

```bash
# 1) 每次重启后先解 slide（64 KiB 对齐，会变）
python _work/py/get_slide.py            # -> slide=0x...

# 2) 触发器自检（安全：不 drain、不 spray、reap 是安全的）
adb shell '/data/local/tmp/t98260 --slide 0x... --dry --rounds 3'

# 3) 写原语一轮（目前 miss；目标可选 bootid/panic/kptr/enforcing/addr:）
adb shell '/data/local/tmp/t98260 --slide 0x... --target bootid --rounds 1 \
           --prefill 3000 --spray 20000 --rcu 300 --norefill'

# oracle
adb shell cat /proc/sys/kernel/random/boot_id
```
