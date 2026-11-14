#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §67: the arm64 hardware-watchpoint oracle is structurally impossible
for uid 2000, and the resulting strategic decision to invest in 98260."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §67 第 67 轮：硬件断点 oracle 在本机**结构上不可用**（arm64 明确禁止）

`work/timer-98260/README.md` §3 第 4 条把"用 `PERF_TYPE_BREAKPOINT` 拿一个通用写
oracle"列为待办，`_work/dev/bpaddr.c` 也一直 EINVAL。真正的原因不是权限，而是 arm64 的
架构约束：

```c
/* arch/arm64/kernel/hw_breakpoint.c:592 */
	/*
	 * Disallow per-task kernel breakpoints since these would
	 * complicate the stepping code.
	 */
	if (hw->ctrl.privilege == AARCH64_BREAKPOINT_EL1 && bp->hw.target)
		return -EINVAL;
```

`arch_build_bp_info()` 对内核地址一律给 `privilege = AARCH64_BREAKPOINT_EL1`
（同文件 511-514 行），而 `perf_event_open(pid=0/pid>0)` 必然设置 `bp->hw.target`
⇒ **凡是"给某个任务装内核地址断点"都被无条件 EINVAL**。

唯一绕过是 system-wide（`pid=-1, cpu=X`，此时 `hw->hw.target == NULL`），但
`perf_event_open` 对 system-wide 要求 `perfmon_capable()`（对 `init_user_ns` 的
`CAP_PERFMON/CAP_SYS_ADMIN`）；`unshare(CLONE_NEWUSER)` 拿到的只是子 userns 的
cap，`capable()` 判定的是 init_user_ns ⇒ **uid 2000 无解**。

另外同文件 572-581 行还有一条对齐约束：AArch64 watchpoint 的
`alignment_mask = 0x7`，`hw->address &= ~7`、`hw->ctrl.len <<= offset` ——
所以即使能开，`boot_id` 的数据地址 `0xffffff8003f6ac44`（4 字节对齐）也会被折叠，
并不能精确盯 8 字节。

⇒ **"任意内核地址写计数"这条路彻底关闭**，两条原语都只能靠副作用/崩溃来判落地。
这条结论值得记住：它同时解释了 `bpaddr.c` 的历史 EINVAL，省掉以后再试。

## §67.1 战略结论：优先投 98260，因为它"失手免费"

对比两条原语在本机的工程性质：

| | 43499（futex-PI 陈旧 waiter） | 98260（`release_task` → `timerqueue_del`） |
|---|---|---|
| 触发 | 确定（`EDEADLK`） | **确定（3/3）** |
| 写值 | 任选"可写地址"（指针写） | **0**（NULL 写） |
| 失手后果 | **panic**（§64/§66：leaf 形状 4/4 崩） | **无**（payload 全零 ⇒ `pc=0` ⇒ parent=NULL ⇒ 只写 `head->rb_node`） |
| 落地判据 | 需要读回（`boot_id`），且会被 mode 破坏 | 把目标设成必崩地址，崩=命中 |
| 剩余卡点 | 盖章命中率 + 失败致命 | **只有一个**：页回收（把我们的页塞进 `posix_timers_cache` 的 order-1 slab） |

也就是说 98260 把问题收敛成**一个可以无成本反复试的回收实验**：
每一轮失手不花钱，命中才会崩（正好当 oracle）。43499 则是每试一次都可能重启动
（~40 s + 不确定信息）。在只剩"页回收"这一环的情况下，**继续投 98260 的性价比明显更高**。

本轮已确认 `work/timer-98260/build_t98260.py` 仍能干净产出
`_work/dev/t98260`（2 270 288 字节，只有 13 个 unused-function 警告），
即下轮可以直接从 README §2.1.1 的方案开始：

1. prefill 到"活跃 slab 只剩 1 个空位"（用 slabinfo 的 slab 计数做反馈）；
2. victim 落进去 ⇒ 该 slab 变满 ⇒ 下一次分配触发 `deactivate_slab()`，满 slab 进 full list；
3. 再 free 该 slab 的 29 个对象 ⇒ inuse→0 走 `__slab_free` 的 discard 分支 ⇒ **页真的回到 buddy**；
4. "等 RCU 落地"改用 slabinfo 的 slabs 数下降做判据，而不是固定 sleep。

## §67.2 本轮产物

| 文件 | 内容 |
|---|---|
| `work/timer-98260/README.md` | 已在 §3 记录 oracle 待办；本轮给出该待办的最终否决理由（见本文 §67） |
| `_work/dev/t98260` | 98260 harness 重新构建通过（下轮迭代起点） |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
