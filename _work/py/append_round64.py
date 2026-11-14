#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §64 (round 64): the leaf-zero task probe reaches rb_erase and dies
walking our own comm bytes; disassembly of rb_erase+0x1c0."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §64 第 64 轮：leaf 写能把链推进到 `rb_erase`，但走进我们自己清零的 comm

### 64.1 新增探针 `GLK_TASK_PROBE`

在 `w2()` 里加了一步：对 `child_task + task_comm_off()` 做 **leaf 零写**
（arm_child 形状 + `GLK_TARGET_RAW=0`、`GLK_PARENT_RAW=(t-8)|1`），跑 8 次，
然后用既有的 `'M'` 命令读 victim 的 `/proc/self/comm` 长度：

| comm_len | 含义 |
|---|---|
| 0 | 零写落在 `[target]` ⇒ **`child_task` 就是 victim，且写落地** |
| 8 | 零写落在 `[target+8]` ⇒ 同上，只是偏移一格 |
| 15 | 没落地，或 `child_task` 不是 victim |

### 64.2 实测：三次都在第一笔就 panic，且死得比 value 臂深得多

```
Unable to handle kernel paging request at virtual address 0034333231305f66
[0034333231305f66] address between user and kernel address ranges
pc : rb_erase+0x1c0/0x344
lr : rt_mutex_adjust_prio_chain+0x518/0x16a4
Call trace: rb_erase+0x1c0 ← remove_waiter+0x364 ← rt_mutex_cleanup_proxy_lock+0xa0 ← futex_lock_pi+0x828
```

故障地址 `0x0034333231305f66` 的小端字节是 `66 5f 30 31 32 33 34 00` = `"f_01234"`，
正是 victim `PR_SET_NAME("ghostleaf_0123456789")` 里 `comm[7..13]`。
⇒ 链**走进了被我们清零/复用的 comm 区域**，把一个字符串当成了 rb 节点的指针。

反汇编（`rb_erase` image off = `0xb01ffc`，kallsyms 编码要去掉 `0x20000000`）：

```
+0x1bc  ldr  x9, [x8, #0x10]      ; x9 = node->rb_left（或 sibling->rb_left）
+0x1c0  ldrb w10, [x9]            ; ← fault：读 x9 的首字节判颜色
+0x1c4  tbnz w10, #0x0, …
```

### 64.3 与 value 臂的对比（这是本轮最有价值的一条）

| 形状 | 目标 | 深度 | 结果 |
|---|---|---|---|
| **value**（`{pc=V, right=0, left=T}`） | `&task->cred` / `&task->pid` | 死在 `rt_mutex_adjust_prio_chain+0x1f8`（`waiter->lock`）或直接跑完 | 16 次尝试，**从不落地**，也不 panic |
| **leaf**（`{pc=(T-8)|1, 0, 0}`） | `&task->comm` | **进到 `rb_erase`**（dequeue 已经发生） | 3/3 第一笔就 panic，死在 `rb_erase+0x1c0` |

两条结论：

1. leaf 形状能让链**真的走到 `rt_mutex_dequeue()` → `rb_erase`**，这是 value 臂在 task 目标上
   从来没到过的深度；说明"dequeue 能不能发生"并不是绝对障碍。
2. `rb_erase` 里 `rebalance != NULL` 才会进 `__rb_erase_color`，而 `rebalance != NULL`
   等价于 **`pc` 是偶数（BLACK）**——我们盖章的 `pc=(T-8)|1` 是奇数（RED）。所以这次
   发生 erase 的**不是我们盖章的那个 waiter**，而是链上另一个（真）waiter；
   我们的 store 只是把 comm 清零了，随后那个真 waiter 的树walk 走进了这块被改过的内存。
   ⇒ **这些 panic 不是写落地，而是"盖章没命中 + 链照常运行"**。

### 64.4 现状判断

* `child_task` 是否等于 victim，**至今无法判读**：探针在写阶段就 panic，`'M'` 永远跑不到。
* value 臂在 task 目标上 16 次不落地、也不 panic ⇒ 要么地址错（写到了别的任务），
  要么盖章没命中（写根本没发生）。两种情况从用户态都不可观测。
* `.data` 目标（`boot_id` 的 ctl_table 条目区）**能稳定落地**（m1/u1 都是第一次就中，
  用文件 `mode` 变化就能看见）⇒ 目标落在 `.data` 与落在 slab/task 之间，成功率差异巨大，
  这更像"盖章命中的 waiter 恰好指向我们目标所在的那类内存"的问题，而不是单纯的概率。

### 64.5 下一步

1. **先让 task 探针不致命**：把 leaf 探针改成"只跑 1 次 + `GLK_LOCK_ZEROPAGE` +
   `GLK_CLEAN_SAFE_R`"，把 `__rb_erase_color` 的入口条件（`pc` 偶）避开的前提是
   **只让盖章命中的那次 erase 发生**；或者干脆用 value 臂 + 1 次尝试，
   以"是否 panic"作为"链是否跑起来"的探针，逐步缩小到"能落地且不崩"的组合。
2. **换掉 `perf_find_task()`**：它是 75/256 票的弱投票，而 L5 的两笔写都依赖它。
   优先做 §63.4 里那条：用 kread 走 `init_task.tasks` 链表按 pid 找到 victim 的
   `task_struct`；这需要先把厂商版 `struct ctl_table` 的 `data` 偏移钉死
   （已知 `mode` 在 `entry+8`、条目步长 `0x40`，下一步探 `entry+0x10/0x18/0x20`）。
3. 备选：`mm_struct.owner` —— KernelSnitch 的 mm 泄漏是可信的，`mm_struct` 里
   `owner` 直接指向 task，可绕开 perf 投票。

### 64.6 本轮产物

| 文件 | 内容 |
|---|---|
| `ghostlock-app/.../cve_2026_43499_backend.cpp` | `GLK_TASK_PROBE`（comm leaf 零写 + `'M'` 判读） |
| `_work/py/patch_task_probe.py` | 上述改动的补丁脚本 |
| `_work/dev/task_probe.sh` / `task_probe2.sh` | 探针跑法（含 `GLK_LOCK_ZEROPAGE` 变体） |
| `_work/pstore_probe1.txt` / `pstore_probe_z1.txt` | 两次 `rb_erase+0x1c0` panic 的完整 ramoops |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
