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

已经做到：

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

1. **给 posix_timers_cache 施加"全局收缩"**：`/sys/kernel/slab/posix_timers_cache/shrink`
   是 root-only；但 `echo 2 > /proc/sys/vm/drop_caches` 也不可写。替代：
   在 drain 后用**大量跨 cache 的分配/释放**把 `cpu_partial` 顶掉并触发
   `unfreeze_partials`（现在是每段 20 ms 喷 500 页，可以改成"先 alloc 再 free
   一轮 kmalloc-8k"）。
2. **换 1:1 的回收介质**：`kmalloc-8k` 的 slab 恰好是 order-1、1 obj/slab，
   一旦拿到就是整块 8 KiB 由我们全权控制。可用面（uid 2000 + SELinux
   enforcing 下需先验证）：`setxattr(user.*, ~8144 B)`（`simple_xattr` 头 0x20，
   payload 需整体后移 0x20）、`add_key("user", ~8168 B)`（`user_key_payload` 头
   0x18）。这两者比 anon 页更可能直接吃到刚释放的 order-1 块。
3. **把 `pc` 换成"节点自身地址"**（self-parent 模式）就能拿到**写内核指针**的
   能力，进而 `task->cred = 我们控制的页`（伪 cred 需要 `init_user_ns` /
   `root_user` / `init_groups`，这些 offset 已经在本目录 `targets.h` 里备好，
   slide 已知）。前提仍是先打通 §2。
4. **另辟蹊径拿可观测性**：`HW_BREAKPOINT`（`CONFIG_HAVE_HW_BREAKPOINT=y`）
   本可给任意内核地址做读写命中计数，`_work/dev/bpaddr.c` 已写好但
   `perf_event_open(PERF_TYPE_BREAKPOINT)` 目前返回 EINVAL，需要查
   arm64 `arch_parse_hw_breakpoint` 的长度/对齐约束（大概率是 `bp_len` 与
   `HW_BREAKPOINT_X` 的组合限制）。修好后可用 W 断点给"写是否落地"做通用 oracle。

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
