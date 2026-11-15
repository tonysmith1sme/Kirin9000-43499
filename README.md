# CVE-2026-43499（GhostLock）— HUAWEI NOP-AN00 移植与研究

> 目标设备：**HUAWEI NOP-AN00（Mate 40 Pro，Kirin 9000）**
> HarmonyOS 3.0.0（Android 12 基线）/ Linux **5.10.43** / 39-bit VA / 4 KiB 页
> HKIP（Huawei Kernel Integrity Protection，跑在 **EL2**）开启 / SELinux enforcing
> 起点权限：`adb shell`，uid 2000，`u:r:shell:s0`；无 BL 解锁、无工程机、无第二台机器。

本文分六块：**漏洞原理 → 本机实现 → 踩过的坑与解法 → 与其他平台的差异 → 现在的困难 → 复现方式**。
所有结论都对应 `work/cve-2026-43499-revisit.md`（下称**主日志**）的 § 编号，可逐条回查。

---

## 0. 一句话现状

写原语已经能在本机**真实落地**（有 HKIP 抓人的现场作证），卡点从“写不进去”
收敛到两个非常具体的问题：**盖章（stamp）的存活率**与 **HKIP 的 gid 分支**。
L5（uid 0 且进程存活）**尚未达成**。

能力阶梯（每条都有真机或反汇编证据）：

| 级别 | 能力 | 状态 |
|---|---|---|
| L1 | KASLR slide | ⚠️ 有（perf 采样），大 slide 下会偏 |
| L2 | 触发：`CMP_REQUEUE_PI → EDEADLK` 留悬空 `pi_blocked_on` | ✅ 确定性 |
| L2' | 伪 `rt_mutex_waiter` 盖章 | ✅ 稳定（但有几何问题，见 §4） |
| L2'' | 任意目标 8 字节写（值 = 任选可写地址） | ✅ 真机落地过多次 |
| L2b | 写 kernel `.data` | ✅ `boot_id` ctl_table 读回 |
| L2c | 用户态读回 | ✅ `/proc/sys/kernel/random/boot_id`、`poolsize` |
| L2d | 4 字节内核读 | ✅ 借 `poolsize` 的 `ctl_table.data`（有校验方法） |
| L3 | `task->cred = &init_cred` 生效 | ✅ 生效（HKIP 当场抓人） |
| L4 | 页归属（让泄漏块变成我们 send 的那一页） | ❌ 卡住（本机关键瓶颈之一） |
| L5 | uid 0 且进程存活 | ❌ 未达成 |

---

## 1. 漏洞原理

### 1.1 缺陷本体

`kernel/locking/rtmutex.c` 的 `remove_waiter()` 在 **代理锁回滚** 路径里用
`current`（发起 requeue 的线程）而不是 `waiter->task` 去清理，于是：

* 真正 waiter 的树节点被 `rt_mutex_dequeue()` 移除了；
* 但 **`waiter->pi_blocked_on` 没有被清**；

而 `waiter` 是 **waiter 线程内核栈上的局部变量**。等这帧栈被复用/回收后，
那个仍被 `task->pi_blocked_on` 引用的 `rt_mutex_waiter` 就成了一份
**内核栈 UAF**（上游修复 `3bfdc63936dd`）。

### 1.2 怎么触发

三线程造 PI 环：

```
waiter : FUTEX_LOCK_PI(chain) 持 chain；FUTEX_WAIT_REQUEUE_PI(wait, 0, target)
owner  : FUTEX_LOCK_PI(target) 持 target；FUTEX_LOCK_PI(chain) 阻塞
main   : FUTEX_CMP_REQUEUE_PI(wait, 1, target)  →  -EDEADLK（errno 35）
```

`-EDEADLK` 表示回滚发生，即上面的清理 bug 被激活；waiter 超时返回后，
悬空指针留在它自己的栈上。

### 1.3 把悬空结构变成写原语

悬空的 `pi_blocked_on` 指向 `waiter`（栈上）。只要我们能让**那块内存**变成
我们控制的内容，后续任何一次让内核走到 `rt_mutex_adjust_prio_chain()` 的操作，
都会把这份"伪 `rt_mutex_waiter`"当成真的来处理。

* **盖章（stamp）**：把 11 个 64 位词贴到那块内存上。本机走 `pselect` 的
  `fd_set` 栈拷贝（5.10 参考实现走信号帧；4.14 走 `select()`；华为 4.19/4.14
  的移植走 `setsockopt(SOL_IP, MCAST_BLOCK_SOURCE)`）。
* **驱动（drive）**：`sched_setattr(waiter_tid, SCHED_BATCH, nice)`。
  只有它走 **MIN chainwalk** 且 `requeue==true`，才会到达
  `rt_mutex_dequeue()` → `rb_erase()`；`FUTEX_LOCK_PI` 走 FULL chainwalk，
  永远不 requeue（这条我们踩了很久，见 §4.2）。

### 1.4 写原语的代数（已定死）

`rb_erase()` 的实现在 `rbtree_augmented.h::__rb_erase_augmented()`：

```c
tmp  = node->rb_left;  child = node->rb_right;
if (!tmp) {                                  /* 叶子/单子分支 */
    pc     = node->__rb_parent_color;        /* 我们盖章的 word0 */
    parent = pc & ~3;
    __rb_change_child(node, child, parent, root);
    if (child) { child->__rb_parent_color = pc; rebalance = NULL; }
    else       rebalance = __rb_is_black(pc) ? parent : NULL;
}
```

于是有两种可用的臂：

| 臂 | 盖章三词 | 落地效果 | 副作用 |
|---|---|---|---|
| **value 臂** | `{pc = V, rb_right = 0, rb_left = T}` | `*(u64*)T = V`（来自 `child->__rb_parent_color = pc`） | `*(V+8)` 或 `*(V+0x10) = T`（`__rb_change_child` 写 parent 的左/右子） |
| **leaf 臂** | `{pc = T-0x10（**红**）, right = 0, left = 0}` | 视 `*(T-8)` 是否等于节点地址而定，可能写 `T` 或 `T-0x10` | 打偏就 fault |

两条硬结论：

1. **value 臂是唯一在本机反复验证过的**（写 `init_cred` 别名到 `task->cred`）。
2. **leaf 臂（零写）在本机不可靠**：`pc` 带黑位会触发 `__rb_erase_color()`，
   解引用兄弟节点 → `rt_mutex_adjust_prio_chain+0x1f8` NULL；去掉黑位又不落地。
   想"写 0"的其它花样都会踩到 `parent==NULL` 分支把 `root->rb_node = T`，
   随后 `rt_mutex_enqueue()` 把 T 当节点走（见 §4.7）。

### 1.5 为什么"1 字节都写不进去"曾经是常态

`rt_mutex_dequeue()` 会把 `lock->waiters.rb_root / rb_leftmost` 留在**我们伪造的
那把锁**里，指向刚刚被擦掉的节点。**第二笔写如果复用同一把锁**，`rb_erase()`
就会在一棵"已经不归我们"的树上走，链**照样干净返回**（verdict=1），
**但 store 落到别处去了**。GOT-W29 的移植把这条写成了明文警告，我们用
"每笔一个新零窗"的办法解决（§4.1）。

---

## 2. 本机实现（NOP-AN00）

### 2.1 地址学

* 镜像 ↔ 线性映射 **delta = 0x80000**（不是 0）。例：
  `init_cred` 镜像 `0xffffffc0137048d0` ↔ 别名 `0xffffff80037848d0`。
* `symlook.py` 的 kallsyms 是 `−0x20000000` 编码，取镜像偏移要再减一次。
* 关键偏移（**本机反汇编 + 真机读回双重确认**）：

| 符号/字段 | 值 | 证据 |
|---|---|---|
| `task->cred` | `0x800` | `__arm64_sys_getuid`: `ldr x8,[x8,#0x800]`；kread 读回 `cred_uid=2000` |
| `task->comm` | `0x810` | `__set_task_comm` 里 `add x22,x19,#0x810` |
| `task->pid` | `0x640` | 只影响 printk 的缓存字段（**不**影响 `task_pid_nr()`，见 §4.5） |
| `task->tasks` | `0x538/0x540` | 链表走查 |
| `cred->uid` | `+0x04` | `__arm64_sys_getuid` + 真机 2000 读回 |
| `cred->user_ns` | `+0x88` | 反汇编 + profile |
| `cred->security` | `+0x78` | `security_cred_free` |
| `init_cred` | `0xffffff80037848d0` | kallsyms |
| `empty_zero_page` | 镜像 `0x03d27000`，别名 `0xffffff8003da7000` | 零窗来源 |
| `random_table[0]`（poolsize）`data` 槽 | 镜像 `0x03b5e5f0` | kread 通道 |
| `selinux_state` | 镜像 `0x03ebb068` | kallsyms |

### 2.2 观测面（比写原语更重要）

| 通道 | 用途 | 注意 |
|---|---|---|
| `/proc/sys/kernel/random/boot_id` | 写 `.data` 后的读回 | oracle 模式下会把 `data` 指针改掉，不能再当判据 |
| `/proc/sys/kernel/random/poolsize` | **4 字节内核读**（把地址写进 `ctl_table.data`） | 每次读 = 一次 chain，有失败率；读回要用语义校验（如 `cred->uid==2000`） |
| pstore `/sys/fs/pstore/console-ramoops-0` | 崩溃现场（world-readable） | **panic 会丢 F2FS 上的用户日志**，pstore 不会 |
| `/proc/<pid>/status` | victim 的 uid/gid | 最无害的 L5 判据（open+read） |

### 2.3 HKIP（本机真正的对手）

HKIP 本体在 **EL2**，内核侧只有上传/展示接口（`platform_source/see/drivers/hhee/hkip/`）。
Kirin 9000 的内核源码（`SkipM4/android_kernel_huawei_kirin9000`，HarmonyOS 3.0.0，
同 SoC）给出了完整实现：

```c
hkip_check_xid_root() = hkip_check_uid_root() ?: hkip_check_gid_root();

hkip_check_uid_root(): if (hkip_get_current_bit(uid_root_bits, true)) return 0;   // 位已置 ⇒ 放行
                       … "UID root escalation!" → force_sig(SIGKILL)
hkip_compute_uid_root(creds) = uid/euid/suid==0 || !cap_isclear(cap_inheritable)
                               || !cap_isclear(cap_permitted)
hkip_compute_gid_root(creds) = gid/sgid==0 || in_egroup(0)

hkip_get_task_bit(bits, task, def):
        pid = task_pid_nr(task);            // = thread_pid->numbers[].nr
        return pid ? hkip_get_bit(bits, pid, PID_MAX) : def;   // pid==0 ⇒ 默认 true(这里 true)

hkip_set_bit(): 只能走 HKIP_HVC_ROWM_SET_BIT（EL1 直写位图页 = ROWM 违例 → panic）
```

三条推论（都被真机验证）：

1. **位图页不能写**：写 `hkip_*_root_bits` 会拿到 `ESR 0x9600004e`（WnR=1、DFSC=0x0E）
   直接 panic。
2. **位只能合法点亮**：`commit_creds()` 会调 `hkip_update_xid_root()`，走 HVC 置位。
   `unshare(CLONE_NEWUSER)` 生成的 cred 带全 `cap_permitted`，于是
   `hkip_compute_uid_root()` 为真 ⇒ **uid 位被合法点亮**（真机实测 `rc=0`，
   随后崩溃点从 uid 分支转到 gid 分支）。
3. **检查的调用点只有两个**：`prepare_creds()` 与 `copy_process()`（pstore 调用栈实证）。
   `getuid()` 这类纯读路径**不触发**。

### 2.4 SELinux

本机 `CONFIG_SECURITY_SELINUX_DEVELOP` 未开：`selinux_state` 没有 `enforcing` 字段，
`/sys/fs/selinux/enforce` 读出来是常量 1。**所以"看 enforcing 查询"永远判断不出
运行期放行**，判据只能是**写操作的 errno**（`EACCES` = 仍拦、`EPERM` = 已放行）。

参考放行点是 `selinux_state.initialized`（`+2`）叶写 0 + `avc_cache.avc_cache_threshold`
叶写 0（GOT-W29 在 HarmonyOS 4.0 真机验证）；我们这条还没在本机跑通（缺可靠的零写，见 §5.2）。

### 2.5 L5 的最小链条（当前设计）

```
unshare(CLONE_NEWUSER)        # 点亮 uid 位（合法，HVC）
task->cred = &init_cred       # value 臂一笔写，uid 变 0
getuid()                      # 只读，不触发 HKIP
park                          # 不 fork、不 prepare_creds、不写管道
```

关键的纪律：**落地之后不要再做任何会进 `prepare_creds()`/`copy_process()` 的事**，
否则 `init_cred` 的 gid=0 会让 gid 分支 BUG 掉整台机器（§4.6）。

---

## 3. 现在的困难（按阻塞程度排序）

### 3.1 P0 盖章存活率（最硬）

`pselect` 的 `fd_set` 拷贝要正好落在"被回收的那帧栈"上，且 11 个词都要盖到。
实测：

* 3 个 `fd_set` × 5 词 = 15 个"全局词"，`GLK_SHIFT` 决定 `waiter 词 → 全局词` 的映射；
* 盖漏 `waiter->lock`（`+0x38`）时，chain 里 `ldar w8,[x25]`（`x25 = waiter->lock = 0`）
  NULL deref —— 这就是 pstore 里那条 `rt_mutex_adjust_prio_chain+0x1f8`，占全部失败的大头；
* 盖偏时还会**静默成功**（verdict=1 但没写进去），必须靠读回判据区分。

### 3.2 P1 零写缺失 → A 路线与 SELinux 都做不了

"把某处写成 0"在本机没有可用形状：leaf 臂不落地/打偏，value 臂写 0 会让
`parent==NULL` 把 `root->rb_node = T`，随后 `rt_mutex_enqueue()` 把 T 当节点走
（在 comm 上实测：fault 地址是 ASCII `"._01234"`）。

### 3.3 P2 L4 页归属未解决

载荷页的**内核地址未知**：`heap.current.base` 只是泄漏出来的 `mm_struct` 页地址。
把 `task->cred` 指进"我们的页"实测读到的是填充图案/垃圾
（`x0 = 0xbaddb01dbaddb01d`、`0x70ed2b28`），因此"在页里造一个假 cred"这条路线
**被 L4 卡死**。

### 3.4 P3 HKIP gid 分支

`init_cred` 的 gid 是 0，而 `hkip_compute_gid_root()` 对 gid 0 报警；
点亮 gid 位同样需要一次 `commit_creds()` 且那次 commit 的 creds 必须是 gid 0 ——
但 `prepare_creds()` 本身就先检查了（pstore：`__sys_setresuid → prepare_creds →
hkip_check_xid_root` → gid 分支 BUG）。**目前唯一绕法是"不去触发它"**，
即 §2.5 的最小链条。

### 3.5 P4 设备稳定性

`/data/local/tmp` 在 panic 后会**静默损坏** push 进去的文件（同一个文件 md5 不同，
表现是"退出码 0、零输出"）。现在所有 push 都过 md5 闸（`run_verified.sh`），
每次运行前先校验。另外：每多一笔 chain，存活概率就乘一次 ~0.4，
所以**探针脚本只允许一条 chain**（`l5_lean.sh`）。

---

## 4. 踩过的坑与解决办法（真机验证过）

| # | 坑 | 现象 | 解法 / 现状 |
|---|---|---|---|
| 4.1 | **伪造锁被复用** | 第二笔写 `verdict=1` 但目标不变、也不崩 | 每笔写从 `empty_zero_page` 取一个**新 0x20 零窗**（128 个/页），账本 `/data/local/tmp/gl.slot` 按 `/proc/stat` 的 `btime` 归零；耗尽即 `fail(36, ENOSPC)`（回绕会 `BUG_ON(w->lock != lock)`） |
| 4.2 | 用 `FUTEX_LOCK_PI` 驱动链 | 30+ 次全灭 | 只有 `sched_setattr` 走 MIN chainwalk 且 `requeue==true`，才能到 `rt_mutex_dequeue()` |
| 4.3 | 第二个 SIGUSR1 打在 pselect 里 | 崩溃点固定 `+0x1f8`（`waiter->lock==0`） | 信号帧会把 `rt_sigframe` 压到印章区上。**但**：`GLK_SIGGUARD`（全程 block SIGUSR1）会让 fd_set 几何整体错位，反而更糟（9/9 全灭）——所以第一击（EDEADLK 后的 wake）必须保留，第二击（punch）可关 |
| 4.4 | 把 `verdict=1` 当成"写执行了" | 误判"落地"十几次 | verdict 只表示链没崩；判据必须是读回（`boot_id`/`poolsize`/`/proc/<pid>/status`） |
| 4.5 | 写 `task->pid = 0` 想绕 HKIP | 仍被抓 | `task_pid_nr()` 读的是 `thread_pid->numbers[].nr`，不是 `task->pid`；而且越界 pid 只给 `false`，**只有 pid==0 或合法置位** |
| 4.6 | 交换后用 `setresgid(0,0,0)` 想点 gid 位 | `prepare_creds()` 里 gid 分支 BUG | `hkip_check_xid_root()` 的调用点就是 `prepare_creds()`；这条路根本到不了。**改成不去触发**（不 fork、不 prepare_creds、不写管道） |
| 4.7 | value 臂写 0 | fault 地址是 comm 的 ASCII（`0x0034333231305fae`） | `parent=0` 会把 `root->rb_node` 指到目标，`rt_mutex_enqueue()` 把目标当节点走。零写目前无解 → 只能绕开 |
| 4.8 | leaf 臂 `pc=(T-8)\|1` | 4/4 panic | 黑位 ⇒ `rebalance=parent` ⇒ `__rb_erase_color()` 解引用兄弟。去掉黑位才不崩，但又不落地 |
| 4.9 | 落地后立刻唤醒 victim | 设备**无 oops 直接重启** | 唤醒/管道写会让 victim 进入需要 `prepare_creds` 的路径（gid BUG）；现用 `GLK_PARK_AFTER_STORE` 落地即 park，读 `/proc` 取证 |
| 4.10 | select 路线从不做 ghost disarm | 悬空 `pi_blocked_on` + 零窗锁里 `wait_lock=1` ⇒ 后续任何 `schedule()` 自旋死锁 ⇒ 看门狗重启、无 oops | `GLK_GHOST_DISARM` 让 select 也跑一遍 disarm（multicast 一直有）；但 disarm 不能救"链本身挂死" |
| 4.11 | `GLK_TIF_FIX` 里的 `sched_yield` | 就在载体前多一个 syscall，几何被扰动 | 关掉它（`GLK_NO_TIF_FIX`）反而更容易落在窗口里 |
| 4.12 | kread 的 plant 会落空 | 两个半字相同、`cred` 读成 `0x…19997c0019997c00` | `kread64` 遇到"两个半字相同"就重读；再加语义校验（`cred->uid == 2000`） |
| 4.13 | `/data/local/tmp` 文件静默损坏 | 二进制"退出码 0、零输出" | push 后 md5 校验（`run_verified.sh`）；panic 之后一律重推 |
| 4.14 | 探针脚本堆功能 | 每多一笔 chain，存活率乘 0.4，9/9 全灭 | 探针只允许一条 chain（`l5_lean.sh`） |

---

## 5. 与其他平台的区别（高通 / 联发科 / 其他厂商）

> 依据：GitHub 上公开的同 CVE 移植 + 两篇技术长文（GOT-W29 的 `TECHNICAL.md`、
> mrx-w09 的 `METHOD.md`/`RESULTS.md`）。同一漏洞，**难点完全不同**。

### 5.1 平台对照

| 平台 / 机型 | 内核 | HKIP 类 EL2 监控 | 载体（stamp） | 难点 | 结果 |
|---|---|---|---|---|---|
| **华为 NOP-AN00（本项目）** | 5.10.43 | **有**（critdata + ROWM 位图） | `pselect` fd_set | HKIP uid/gid 位、盖章存活率、L4 | 未达 L5 |
| 华为 nova6（Kirin 990, HarmonyOS 4.2） | 5.10.43 | 有 | fd_set | 同 SoC 同版本，给过 `pid=0` 的提示（本机不适用，见 4.5） | 移植方案 |
| 华为 MRX-W09（MatePad Pro 10.8, Kirin 990, EMUI 11） | 4.14.116 | **无**（EMUI 时代） | `select()` | 帧布局与 5.x 不同；作者改用 select 的栈拷贝，给出"park 线程把窗口钉住"的做法 | ✅ 完整 root |
| 华为 GOT-W29（MatePad Pro 11, SM8250, HarmonyOS 4.0） | 4.19.157-perf | 无（高通平台） | `setsockopt(MCAST_BLOCK_SOURCE)` | 需要 `empty_zero_page` 槽账本、TIF 缓解、`--detach` 保活 | ✅ A 路线真机 uid 0 + `u:r:shell:s0` |
| 高通 Redmi K40（SD870） | 4.19 | 无 | LD_PRELOAD 注入 | 4.19 的 waiter 布局 | PoC |
| 高通 一加/ColorOS | 5.15 系 | 无 | MCAST | 锁 BL 前提；KernelSU 集成 | 可用 |
| 三星 Galaxy S22U | 5.10 | 无（有 KNOX，但不在 EL2 抓 cred） | 与本项目同代 | 与我们同内核版本，偏移可互相参考 | 完整链 |
| 三星 Galaxy A17 / GhostSam | 6.1 / 5.15 | 无 | 各自适配 | 临时 root（重启失效） | 可用 |
| **联发科 iQOO Z9 5G / vivo T3 5G（Dimensity 7200, MT6886）** | 5.15.178 | 无 | 公开实现 | MTK 平台的 `file_operations` 与 GKI 差异 | APK+payload |
| **联发科 POCO F3 GT（Dimensity 1200, aresin）** | 4.14.186 | 无 | 公开实现 | 4.14 老内核 + MTK 特定结构 | 可用 |
| 亚马逊 Fire（R0rt1z2） | 4.14 | 无 | 参考实现 | — | 可用 |
| 通用 GKI（`popsicle`, 6.12-android16） | 6.12 | 无 | 参考实现 | 6.12 的 waiter 布局（compact） | 参考 |

### 5.2 三点结构性差异

1. **EL2 完整性监控（只有华为麒麟有）**
   高通的机型没有 HKIP：`cred` 换成 `init_cred` 之后**没人管**，
   所以它们能直接 `task->cred = &init_cred` 完事。麒麟上这一步会被 EL2 抓，
   而且抓的方式是 **BUG/panic**（不是 kill），所以"试错"的代价是整台设备重启。
   注意：GOT-W29 虽然是华为设备，但 SoC 是高通（kona），也没这套 critdata 保护。

2. **载体通道决定可靠性**
   * 5.x 参考 / 本机：`pselect` 的 fd_set 栈拷贝 —— **几何依赖信号帧**，
     所以"SIGUSR1 什么时候到"直接决定成败；
   * 4.14（华为 mrx-w09）：`select()` 栈拷贝 + **park 线程**把窗口钉住；
   * 华为 4.19/4.14 与高通多数移植：`setsockopt(SOL_IP, MCAST_BLOCK_SOURCE)` ——
     拷贝深度 `0x210`，waiter 固定在 `buf+0x60`，**与信号帧无关**，
     这正是我们下一阶段要换过去的方案。

3. **A 路线 vs B 路线**
   高通/三星的成熟实现普遍不用 `&init_cred`（那会带来 `put_cred_rcu → kmem_cache_free`
   panic、kernel 域不能 exec 等问题），而是：
   **把 live cred 的 id 字段清零 → `setresuid(0,0,0)` → `prepare_creds()/commit_creds()`
   生成"合法的 private root cred"，SELinux 上下文保持不变**。
   这条路在我们这里被两件事挡住：**零写不可用**（4.7/4.8）与
   **`prepare_creds()` 自带的 HKIP 检查**（4.6）。

---

## 6. 复现

```sh
# native（NDK 静态，产物 build/native/ghostlock）
python _work/py/build_ghostlock_native.py

# 推送到设备：二进制 + profile + 探针脚本；每次都过 md5 闸
adb push build/native/ghostlock /data/local/tmp/glkXX
adb shell 'chmod 755 /data/local/tmp/glkXX; sync; md5sum /data/local/tmp/glkXX'

# 单链探针（唯一允许的探针形状）：unshare → 一笔 cred store → 读 /proc → park
adb push _work/dev/l5_lean.sh /data/local/tmp/l5_lean.sh
adb shell 'sh /data/local/tmp/l5_lean.sh'
adb shell 'grep -a "L5 evidence" /data/local/tmp/l5_r*.log'   # Uid: 0 ⇒ L5

# 崩溃现场
adb shell 'grep -n "Internal error" /sys/fs/pstore/console-ramoops-0 | head'
adb shell 'sh /data/local/tmp/glk_q5.sh'      # 打印 pc/lr/x0
```

判读三态（必须区分）：

| 日志 | 含义 |
|---|---|
| `child uid = 0` / `Uid:[ 0 0 0 0 ]` | **落地 + 存活** ⇒ L5 |
| `child uid = 2000`（或 `Uid: 2000`） | 链走完但**没写进去** |
| 日志停在 `heap spray done` / `PI route done` 且设备重启 | 链挂死；有无 pstore oops 决定是 fault 还是自旋死锁 |

常用开关（全部有真机样本）：

| 开关 | 作用 |
|---|---|
| `GLK_LOCK_ZEROSLOT` | 每笔写取新 `empty_zero_page` 零窗（**必须开**） |
| `GLK_SIGKICK` | EDEADLK 后的 wake + SIGUSR1 编排（**必须开**） |
| `GLK_NO_PUNCH` | 关掉成功后的第二次 SIGUSR1 |
| `GLK_NO_TIF_FIX` | 关掉载体前的 `sched_yield` |
| `GLK_HKIP_UNSHARE` | victim 内 `unshare(CLONE_NEWUSER)`，合法点亮 uid 位 |
| `GLK_PARK_AFTER_STORE` | store 后立刻 park + 读 `/proc/<pid>/status` |
| `GLK_GHOST_DISARM` | select 路线也做一次 ghost disarm |
| `GLK_NO_PID0` / `GLK_L5_PARK` | 跳过 pid0 写 / 成功后整体 park |

---

## 7. 目录

```
README.md                     本文
work/cve-2026-43499-revisit.md 主日志（§1–§107，所有实验与判读的原始记录）
work/huawei-ports-survey.md    华为/鸿蒙同族机型调研（含源码级 HKIP 事实）
ghostlock-app/                 攻击 runtime（C++23，NDK 静态）
  src/core/route/select_stack_route.cpp       select 载体 + 零窗轮转 + TIF 缓解
  src/core/race/threads.cpp                   waiter/owner/consumer 编排、SIGKICK、disarm
  src/core/session/backend/cve_2026_43499_backend.cpp  L1–L5 流程与所有探针
  src/core/support/util.cpp                   载荷页构造（含假 cred 布局）
_work/py/                      构建、符号、偏移、补丁脚本
_work/dev/                     真机脚本（探针、扫描、pstore 取证）
```

---

## 8. 相关文献与仓库

* [GOT-W29 移植（华为 MatePad Pro 11 / HarmonyOS 4.0 / 4.19）](https://github.com/zzzxxxxxxxxxx/GhostLock-GOT-W29)
  —— `TECHNICAL.md` 是最完整的一份工程记录：载体几何、零窗槽账本、TIF 缓解、
  失败率、SELinux 放行点、A 路线写法。
* [Kirin 9000 / HarmonyOS 3.0.0 内核源码](https://github.com/SkipM4/android_kernel_huawei_kirin9000)
  —— HKIP 实现（`security/hkip_atkinfo`、`platform_source/see/drivers/hhee/hkip/critdata.c`）、
  `include/platform_include/see/hkip.h` 的 HVC ID 表。
* [mrx-w09 移植（华为 Kirin 990 / 4.14.116）](https://gitlab.com/0ch4/mrx-w09-ghostlock)
  —— 4.14 上改用 `select()` 载体与 park 线程的方法论。
* [nova6 移植方案（同 SoC、同 5.10.43）](https://github.com/Eknight-Eutopia/GhostLock-Huawei-HWWLZ)。
* 高通：[Redmi K40 4.19 PoC](https://github.com/yijiacloud/ghostlock-cve-2026-43499-4.19-k40)、
  [一加/ColorOS](https://github.com/JoinChang/ghostlock-oneplus)、
  [三星 S22U（5.10 完整链）](https://github.com/sarabpal-dev/IonStack-S22U)。
* 联发科：[POCO F3 GT / Dimensity 1200 / 4.14.186](https://github.com/NothingFumo/ghostlock-aresin)、
  [iQOO Z9 5G & vivo T3 5G / Dimensity 7200 / 5.15.178](https://github.com/ankitrawatgit/iQOO-Z9_5G-vivo-T3_5G-Root-GhostLock)。
* 上游参考实现：[popsicle（6.12 GKI）](https://github.com/x-spy/CVE-2026-43499-popsicle)、
  [ghostlock-app](https://github.com/YuKongA/ghostlock-app)、
  [GhostSam](https://github.com/snothin/GhostSam)、
  [R0rt1z2/GhostLock（4.14）](https://github.com/R0rt1z2/GhostLock)。
