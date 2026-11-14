#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §60 (round 60) to the master log: HKIP root-bit analysis, the
task->pid == 0 bypass, the leaf-write RB_RED fix, the GLK_L5 chain and the
device experiments that followed."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §60 第 60 轮：HKIP 的两条硬结论 + L5 链（pid0 → cred=init_cred）

### 60.1 结论速览

1. HKIP 的 uid/gid root 判定**不是看 cred 值，而是看"本任务 pid 的基线位"**；基线位在
   `hkip_uid_root_bits` / `hkip_gid_root_bits` 两张定长（`PID_MAX_DEFAULT`=32768）位图里，
   由 HHEE 用 `ROWM` 保护，EL1 只能通过 `HKIP_HVC_ROWM_SET_BIT` 间接置位。
2. `hkip_get_task_bit()` 在 `task_pid_nr()==0` 时直接返回 `def_value`（两处调用都传 `true`）
   ⇒ **把 `task->pid`/`task->tgid` 清零就能整体绕过 uid 与 gid 两条检查**，不碰位图、不发 HVC、
   不触发 `critdata.c` 的 `BUG()`。
3. 顺着这条思路把 L5 实现成 `GLK_L5` 链（先写 pid0，再写 `cred = init_cred`），代码已就绪；
   本轮卡在**写原语落地率**上：17 次真机写全部没有落地（见 60.7）。
4. 顺带修好了写原语的"零写臂"：leaf 写必须把 `pc` 的 bit0 置 1（RB_RED），否则
   `__rb_erase_color()` 会沿伪 parent 走并 panic —— 这才是 W1 在本机一直不可用的真因（60.5）。

### 60.2 HKIP 源码事实（逐条对齐 `platform_source/see/drivers/hhee/`）

| 函数 / 宏 | 位置 | 语义 |
|---|---|---|
| `hkip_get_bit(bits,pos,max)` | `include/platform_include/see/hkip.h:32` | `pos >= max` 时**返回 false**；否则读 `bits[pos/8]` 的第 `pos%8` 位 |
| `hkip_set_bit(bits,pos,max,value)` | `hkip.h:39` | 位值已等于 `value` 就**直接返回**（不发 HVC）；否则 `hkip_hvc4(HKIP_HVC_ROWM_SET_BIT, bits, pos, value)`，返回非 0 就 `BUG()` |
| `hkip_get_task_bit(bits,task,def)` | `hkip.h:54` | `pid=task_pid_nr(task)`；`pid != 0` 走位图，**`pid == 0` 返回 `def`** |
| `hkip_set_task_bit` | `hkip.h:63` | `pid == 0` 时**什么都不做**（连 HVC 都不发） |
| `hkip_check_uid_root()` | `hkip/critdata.c:77` | 位为真 → 返回 0；否则若 `hkip_compute_uid_root(creds) \|\| fsuid==0` → `pr_alert("UID root escalation!")` + `force_sig(SIGKILL)` + `-EPERM` |
| `hkip_check_gid_root()` | `critdata.c:117` | 同上，判据换成 gid/sgid/`in_egroup_p(0)` |
| `hkip_check_xid_root()` | `critdata.c:146` | `uid ?: gid`（GNU 短路；uid 检查失败时已经 SIGKILL 过了） |
| `hkip_compute_uid_root` | `critdata.c:64` | `uid/euid/suid == 0` **或** `cap_inheritable`/`cap_permitted` 非空 |
| `hkip_compute_gid_root` | `critdata.c:110` | `gid/sgid == 0` **或** `in_egroup_p(0)`（注意 `in_egroup_p` 用的是 `current_cred()`，不是入参 creds） |
| `hkip_init_task()` | `critdata.c:160` | fork 时按**子任务**当前 creds 置位 |
| `hkip_update_xid_root()` | `critdata.c:152` → `cred.c:525` | `commit_creds()` 末尾按**新** creds 置位 |

调用点（全树 grep）：`fork.c:2052`（`hkip_check_xid_root`，在 `copy_process` 里对 current）、
`fork.c:2332`（`hkip_init_task(p)`）、`cred.c:297`（`prepare_creds`）、`cred.c:525`
（`commit_creds`）、`security/commoncap.c:74`（`cap_capable`）、`fs/namei.c:310/314`
（路径权限检查也会调）。

### 60.3 为什么"换 cred 指针"必死，以及为什么 userns 救不了

* 位图按 pid 定长 32768；`pid >= 32768` 时 `hkip_get_bit` **恒 false**（不是 `def_value`）
  ⇒ 之前把 `pid_max` 写大之后 netd 被误杀就是这条。
* 位是**持久**的（没有 task 退出的清理钩子），但**任何一次 `commit_creds`/`hkip_init_task`
  都会按当时的 creds 重算**：`hkip_set_bit(..., value=false)` 与位为 1 不相等 ⇒ 发 HVC 把它**清掉**。
  所以"先让某个 root 进程的 pid 帮我点亮"这条路也走不通。
* `unshare(CLONE_NEWUSER)` **确实能让 HVC 成功**：实测
  `unshare -U cat /proc/self/status` 不崩不杀，说明 EL2 接受内核侧置位
  （`cap_permitted` 变全域 ⇒ `hkip_compute_uid_root` 为真 ⇒ uid 位被置 1）。
* 但 gid 位要求 `gid/sgid/egid == 0`（**全局** 0）。在 userns 里最多把自己映射成 kgid 2000
  （`/proc/self/gid_map` 的单行 + 只准映射自身 gid 规则），拿不到全局 0；而且 unshare 的那次
  `commit_creds` 又会按 `hkip_compute_gid_root == false` 把 gid 位重算清零。
  ⇒ **userns 路线无法同时点亮 uid + gid 两位**，cred 换指针后 `hkip_check_gid_root` 必杀。
* 结论：cred 路线要活，只能**绕开"位"**，不能指望点亮"位"。

### 60.4 绕开的方式：`task->pid = 0`

`hkip_get_task_bit(bits, task, true)` 的 `pid == 0` 分支返回 `true`，`hkip_set_task_bit` 的
`pid == 0` 分支直接跳过 ⇒ 把 pid 清零后：

* `hkip_check_uid_root()` / `hkip_check_gid_root()` 都在第一行就放行，不看 cred；
* 之后的 `commit_creds`/fork 不再写位图（`pid == 0` 分支），**不会误清任何真 root 进程的位**；
* 写值选 `PAGE_OFFSET = 0xffffff8000000000`：低 32 位为 0 ⇒ `pid = 0`，高 32 位 `0xffffff80`
  ⇒ `tgid = 0xffffff80`；第二笔 `*(PAGE_OFFSET+8)` 落在 `phys memstart+8`，即 `_text`
  之前的镜像头填充区，不在任何活数据上；
* `task_struct->thread_pid` 不变 ⇒ `getpid()`、信号、`wait`、`/proc` 查找全部照旧，
  只有 `task_pid_nr()`（printk、procinfo 之类）会显示 0；
* 副作用是好的：之后这个任务 fork 出来的子任务在 `hkip_init_task()` 里按 `init_cred`
  计算，**uid 位和 gid 位都会被 HVC 置真** ⇒ 子进程是"合法的"root，可以 fork/exec 全速跑。

### 60.5 零写臂的修复（W1 在本机不可用的真因）

`include/linux/rbtree_augmented.h:221`：

```c
rebalance = __rb_is_black(pc) ? parent : NULL;      /* pc = node->__rb_parent_color */
```

`__rb_is_black(pc)` 是宏 `((pc) & 1)`（`rbtree_augmented.h:151` → `__rb_color`）。旧实现
（`payload_write_layout`）把 leaf 写的 `pc` 设成 `target - 8`：偶数 ⇒ black ⇒
`rebalance = parent = target-8` ⇒ 进 `__rb_erase_color(target-8, ...)`，而这个"parent"
根本不是 rb_node，于是把 `*(target+8)` 当 sibling 指针解引用 —— 这正是
`_work/../` 里记的"zero write ... sends `__rb_erase_color()` after a bogus parent and panics"。

改成 `(target - 8) | 1`（RB_RED）后 `rebalance = NULL`，只剩
`__rb_change_child(node, NULL, parent, root)`：读 `*(parent+0x10) = *(target+8)`，与 node 比较，
通常不等 ⇒ `*(parent+0x08) = *(target) = NULL`。**这就是干净的任意地址 8 字节零写**，
且 `__rb_parent()` 用 `~3` 掩码，parent 仍解析成 `target-8`，落点不变。

改动：`ghostlock-app/src/core/memory/payload_builder.cpp`（`layout.parent`）+ 固定向量
（`expected_pc` 由 `...2ff8` 改为 `...2ff9`）。解锁的用途：零写 `selinux_enforcing`、
`task->pid`、`cred->uid/uid+gid`（4 笔）等。

### 60.6 实现：`GLK_L5`

位置 `ghostlock-app/src/core/session/backend/cve_2026_43499_backend.cpp` 的 `w2()`，紧跟
`vr.ko` 那步之后、原 W2 之前。两步都是 arm_child 值写（`{pc=value, right=0, left=target}`，
即已验形的 `!child` 臂，`rebalance` 恒 NULL），只换 T/V：

| 步 | T | V | 效果 |
|---|---|---|---|
| 1 | `child_task + profile::task_pid_off()` | `0xffffff8000000000` | `pid = 0`、`tgid = 0xffffff80`，HKIP 两条检查失效 |
| 2 | `child_task + profile::task_cred_off()` | `data_alias(init_cred)` = `0xffffff80037848d0` | `cred = &init_cred`（uid 0 / gid 0 / caps 全满 / kernel SID） |

细节：

* T/V 通过 `GLK_TARGET_RAW` / `GLK_PARENT_RAW` + `GLK_ARM_CHILD` 注入，因此**不动**
  盖章表与 payload 页布局；两次写之间用 `setenv` 换地址，写完 `unsetenv` 复原，后续 W3 不受影响。
* 判定**只看** `victim::verify_w2_stage`（victim 回 `getuid()`）。`attack_write()` 的返回值在
  `GLK_DRIVE` 下恒为"没落地"（`outcome_with_counters` 把 `success==0` 降级成 RETRYABLE），
  不能当真。
* `init_cred` 别名实测 `0xffffff80037848d0`（image off `0x37048d0` + delta `0x80000`），
  运行日志里 `init_cred image=ffffffc0137048d0 alias=ffffff80037848d0` 与 profile 一致。

### 60.7 本轮真机实验记录

| # | 配方 / 变化 | 目标 | 结果 |
|---|---|---|---|
| 1 | `GLK_L5`（+原 arm_child 配方） | `task+0x640` ×4、`task+0x800` ×4 | 8 次写全部未落地；victim 未报 uid 0；**设备未崩** |
| 2 | oracle A/B：`glkUQ`（旧）×3 + `glkL6`（新）×3 | `sysctl_bootid` 别名 | 6+6 次 `NOCHANGE`（含冷启后 MemFree 2.9 GB 的一次） |
| 3 | 同上，冷启后立刻跑 | 同上 | 仍 `NOCHANGE` ⇒ **不是我的改动回归，也不是内存压力** |
| 4 | `GLK_ORDERED=1` | 同上 | **panic**：`rt_mutex_adjust_prio_chain+0x1f8` ← `task_blocks_on_rt_mutex` ← `futex_lock_pi`，wild read `0x002e148aa3f97500`（`WnR=0`） |

第 4 条的意义：`GLK_ORDERED` 让 consumer 等到"盖章完成"才开火，链**确实跑到了我们的伪
waiter**（否则不会在 `rt_mutex_adjust_prio_chain` 里读到野指针），只是尾巴在伪 task/lock
上失手。也就是说：**ORDERED 是把链推进到 `rt_mutex_dequeue()` 的关键旋钮**，缺的是让尾巴活下来
（`waiter->task` / `lock->owner` / `pi_top_task` 的选择）。

落地率现状：从 §59 的唯一一次成功（`boot_id` 读回）之后，累计 17 次写全部未落地。
`success=0`（consumer 的 `FUTEX_LOCK_PI` 3 ms 超时）在所有运行里都出现，说明链没有走完。

### 60.8 下一步（按优先级）

1. **ORDERED 形状矩阵**：`ORDERED` / `+OWNER_INIT` / `+TASK_INIT` / `+NO_LOCK` / 去掉
   `FAKE_TOP`，判据两条：`boot_id` 是否变（落地）、设备是否崩（尾巴）。目标是找到"落地且不崩"。
2. **落地率量化**：固定配方跑 N=10 记命中数；ORDERED 系列若 >0 就把 `GLK_L5` 的两次写换成 ORDERED。
3. **一旦两次写同时落地**，验证顺序：victim 报 uid 0 → 存活 10 s → fork 出的 worker 报 uid 0
   （验证 60.4 最后那条"子任务位会被合法置真"）→ handoff 到 KernelSU。
4. 备选：把 `init_cred` 的 gid/suid 污染（值写的第二笔落在 `init_cred+8`）记进风险表，必要时
   改用零写臂分 4 笔把 `cred->uid/gid/suid/sgid` 清 0（需先拿到 cred 地址）。

### 60.9 本轮产物

| 文件 | 内容 |
|---|---|
| `ghostlock-app/src/core/memory/payload_builder.cpp` | leaf 写 `pc = (target-8) \| 1`（RB_RED），固定向量同步 |
| `ghostlock-app/src/core/session/backend/cve_2026_43499_backend.cpp` | `GLK_L5` 两步写 + `GLK_W2_CRED` 目标 |
| `_work/dev/l5_one.sh` | 一次 L5 尝试（L5 链 + 日志筛选） |
| `_work/dev/ctl_one.sh` / `_work/dev/ab_bootid.sh` / `_work/dev/or_one.sh` | boot_id oracle 单次 / A-B / 带额外旋钮 |
| `_work/l5_a.log` | 第一次 L5 运行全量日志（8 次写、未落地） |
| `_work/pstore_l5a.txt` | `GLK_ORDERED` 那次 panic 的完整 ramoops |
| `ghostlock-app/build/native/ghostlock` → 设备 `/data/local/tmp/glkL6` | 本轮二进制 |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', LOG, os.path.getsize(LOG), 'bytes')
