#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §82: perf's child_task is unusable; per-thread uid verifier; the
mm->owner route and its offset from the image."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §82 第 82 轮：`child_task` 两条路都排除了；改用 `mm->owner`

### 82.1 单写自测 + 逐线程 uid 扫描（免费验证器）

`GLK_L5_SELF`：把 `child_task + 0x800` 写成 `init_cred`，然后
① 看 `/proc/self/status` 的 Uid，② **扫 `/proc/self/task/*/status`**（每个线程自己的 cred）：

```
L5 self: uid before=2000 child_task=0xffffff816bf85b80
L5 self: write_ok=1 uid after=2000
L5 self: tid=8033 uid=2000
L5 self: tid=8036 uid=2000
```

写**确实落地**（`write_ok=1`），而我们进程的每个线程都还是 2000
⇒ **`child_task` 也不是本进程的任务**。结合 §79.2 的 comm 校验（也不是 victim），
结论：`perf_find_task()` 给出的地址**不能用**。
（副产品：`/proc/self/task/*/status` 扫描是一个**完全免费**的"是否拿到 root"判据，
以后所有 L5 尝试都可以用它，不必再走链去读。）

### 82.2 新路线：`mm->owner`

KernelSnitch 泄漏的 `mm_struct` 是**可靠的**（页归属一直在用），
所以只要拿到 `mm->owner` 的偏移，就能一次读出本进程的 `task_struct`。

从镜像反汇编 `mm_update_next_owner(mm)`（符号 off `0x0200ce1cc`）的头几条：

```asm
+0x001c  ldr  x8, [x0, #0x330]     ; x0 = mm ⇒ 候选 mm->owner = 0x330
+0x0038  add  x28, x26, #0x660
+0x00c8  ldr  x9, [x26, #0x650]
+0x00cc  ldr  x8, [x9, #0x660]
```

⇒ `mm->owner` 很可能是 **0x330**（0x408 那次读回 0，说明 nova6 的
`MM_OWNER_OFF 1032` 不适用于本机）。

`GLK_L5_MM` 已实现：`lo = kread32(mm+0x330)`、`hi = kread32(mm+0x334)`
⇒ **精确 8 字节指针**（不用猜高半）→ 一次 cred 写 → 免费线程扫描验证。

### 82.3 一个顺序坑（已修）

第一次跑 `GLK_L5_MM` 时：

```
L5 mm: leaked mm=0x0000000000000000
[spray] mm_struct leaked=0xffffff832b0d7800 +1184ms     ← 泄漏发生在这之后
```

⇒ L5 段执行在 KernelSnitch 的 spray **之前**，`last_mm_struct` 那时还是 0。
已把 MM 段移到 victim 校验失败之后（那时 spray 一定跑过了）。

### 82.4 现状

| 能力 | 状态 |
|---|---|
| 写（指针值） | ✅ 落地即诚实（`success`），~50–60% |
| 读（4 字节） | ✅ 已在 `pid_max`、`init_task.comm`("swap") 上验证 |
| `task_struct` 偏移 | ✅ cred 0x800 / comm 0x810（反汇编 + 实机双向确认） |
| "是否 root" 判据 | ✅ 免费（`/proc/self/task/*/status`） |
| **目标 task 地址** | ❌ perf 泄漏不可用；`mm->owner @0x330` 是本轮新路径，待验证 |

### 82.5 下一轮

1. 跑 `GLK_L5_MM` 直到两次 kread 都落地，看 `L5 mm: owner ... task=0xffffff8...` 是否像指针；
2. 像指针 → cred 写 + 线程扫描；若 uid 0 ⇒ **L5 完成**；
3. 不像 → 在 `mm` 上扫 0x300–0x420 的候选 owner 偏移（每次 2 读，先低半判断像不像指针）。
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
