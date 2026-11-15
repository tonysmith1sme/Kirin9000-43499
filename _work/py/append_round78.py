#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §78: the single-write child_task check, and the target-address
dependence it exposed (task targets panic where .data targets land)."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §78 第 78 轮：单写版 `child_task` 校验；任务目标地址的落地率明显更差

### 78.1 把"4–6 次读"的链表走查换成"1 次写"的校验

`GLK_TASK_CHECK`：把 `child_task + comm_off (0x830)` 写成 `0xffffff8001234567`，
然后立刻读 `/proc/<child_pid>/comm`：

* 名字变了 ⇒ perf 给的 `child_task` **就是 victim**，而且任务相对写能落地；
* 名字没变 ⇒ 地址是错的。

一次写就够，整条 L5 链因此只需要 3 次写（校验 → cred → pid0），
比链走查（4–6 次读，每次都要过链）便宜得多。

### 78.2 一个脚本 bug（已修）

第一版 `task_check.sh` **漏了 `GLK_L5=1`**，于是 L5 段根本没执行 ——
日志里那两条 `success=1` 是正常 W2/W3 的写，不是校验。
（教训：所有 L5 相关脚本都要显式带 `GLK_L5=1`。）

### 78.3 三次尝试全部在写里崩掉 —— 目标地址影响落地率

修好脚本后连跑三次，日志都停在同一处（`=== L5: comm check ===` 之后没有 `success=`）：

```
c3: child_task=0xffffff822f9f5b80  target=0xffffff822f9f6390
c4: child_task=0xffffff824b270000  target=0xffffff824b270810
c5: child_task=0xffffff824c746ac0  target=0xffffff824c7472d0
```

三次都没打印 `success=` ⇒ 链没走完就 panic 了。

对照同一配方打 `.data` 目标（`0xffffff8003bde5f0`，kread 的 data 槽）：
最近 6 次里 4 次 `success=1`。**差距明显**。

这和 §65 的记录要一起看：那时是"value 臂打 task 目标 16 次从未落地也从未 panic"，
现在是"打 task 目标 3/3 panic"。两次合起来的判读是：
**链的成败与目标地址落在哪个区间有关**（`0xffffff80…` 的 .data/.bss 段 vs
`0xffffff82…` 的 slab 段），而不是纯粹随机。

可能的机制：落地的关键是 `rb_erase` 在 `T` 上做的三步（`__rb_change_child`、
`__rb_rotate_set_parents`、`tmp->__rb_parent_color = pc`）都能安全完成；
`T` 在 slab 段时，`T-8` 附近的邻居字节（`__rb_change_child` 会读 `parent->rb_left/right`）
与 .data 段不同，一旦链在更早的 `+0x1f8` 之外的位置踩到脏值就会崩在不同的地方。

### 78.4 下一轮

1. **量化**：同一配方、同一 boot 内交替打 `.data` 目标与 task 目标各 6 次，
   统计 `success=1` 的比例，确认 §78.3 的差异不是巧合。
2. 若确认 task 目标系统性地更差，则改策略：**不要打 task 字段**，
   而是把 `child_task` 换成"`.data` 段里的目标"——
   但 cred/pid 都必须在 task_struct 里，所以这条不通；
   替代方案是回到链走查（读是 `.data` 槽，安全地多）**只读一次**
   （`init_task.tasks.prev` 的低 32 位足够试探：线性映射高 32 位在同一 boot 内
   可从 `child_task` 的泄漏值借用，若两者物理区间接近则可猜），
   或者用 `GLK_SHIFT` 的其他取值专门优化 task 目标的落地率。
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
