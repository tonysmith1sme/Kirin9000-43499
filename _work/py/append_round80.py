#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §80: kread validated against init_task->comm ("swap"), tasks offset
confirmed, child_task is the list tail, and the silent-miss hazard."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §80 第 80 轮：kread 拿 `init_task` 自证；`child_task` 是链表尾（不是 victim）

### 80.1 用"已知任务"验证 kread 与偏移

`init_task` 的别名是确定的（`0xffffff8003774980`），它的 `comm` 应当是 `"swap"`：

```
pool_scan.sh W0 ffffff8003775190 ffffff8003bde5f0
  → poolsize 32768 -> 1885435763   (= 0x70617773 = "swap"，小端)
```

⇒ **一次同时证明了三件事**：
1. `kread32` 机制成立（前面用 `pid_max` → 32768 也验证过）；
2. `comm` 偏移就是 **0x810**（与 §79.1 的反汇编一致）；
3. `init_task` 的别名/滑动计算正确。

### 80.2 `tasks` 偏移也是 0x538，而且 `child_task` 就是链表尾

第 18 轮那次 l1 运行（kread 成功落地）：

```
child_task=0xffffff82eddfbd00
L5 low32: lo=0xeddfc238 hi=0xffffff8200000000 cand=0xffffff82eddfbd00
```

`cand = (hi|lo) - 0x538` **恰好等于 `child_task`** ⇒
`init_task.tasks.prev - 0x538 == child_task`，即 **`tasks` 在 0x538 ✓**，
而 perf 泄漏的 `child_task` 是**链表尾**（最近创建的那个任务）。

链表尾是**竞态线程**（waiter/owner/consumer，都在 victim 之后创建），
所以 `child_task ≠ victim` —— 这与 §79.2 的 comm 校验结论完全吻合。

### 80.3 新发现的陷阱：kread 的"静默 miss"

`poolsize` 的默认值就是 **4096**，所以**写没落地时读到的 4096，与"真的读到 4096"
无法区分**。本轮 T0/W0 那几次里，T0 读回 4096 就是一次 miss（同一次运行的 W0 读回
"swap" 才说明机制没问题）。

已修（`patch_kread_verdict.py`）：`kread32` 现在**先看 `l5_write` 的返回值**，
不落地就重试一次，仍不落地返回 `0xffffffff`（调用方据此中止）。

### 80.4 现在的瓶颈与最优解

写失败几乎总是 panic（`+0x1f8`），所以"每次读 1–2 次写"的走查代价很高。
**最优解是让 victim 重新成为链表尾**：

> 把 `spawn_victim()` 移到竞态线程创建**之后**（或至少在 L5 阶段重新 fork 一个
> "替身"并立刻用它做目标）。

这样 `tail == victim`，走查退化成 **0 跳**（甚至不需要读）：
直接 `task = init_task.tasks.prev - 0x538`，一次读都不用，只需 cred+pid0 两次写。

### 80.5 本轮产物

| 文件 | 内容 |
|---|---|
| `ghostlock-app/.../cve_2026_43499_backend.cpp` | `GLK_TASK_LOW32`、`GLK_TASK_HOP`、`kread32` 的落地校验（`patch_task_low32.py`、`patch_task_hop.py`、`patch_kread_verdict.py`） |
| `_work/dev/l5_low32.sh` / `l5_hop.sh` | 两种跑法 |
| `_work/lw_l1.log` / `lh_h1.log` / `lh_k4.log` | 本轮证据 |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
