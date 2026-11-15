#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §83: mm->owner is 0 at both candidate offsets; the mm route is dead;
and each write re-leaks the mm."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §83 第 83 轮：`mm->owner` 两个候选偏移都是 0 —— mm 路线也断了

### 83.1 实跑数据（q1）

```
L5 kread: data slot ... value=0xffffff8003774ec0        ← 占位读（触发 spray）
[spray] mm_struct leaked=0xffffff824f8cfbc0 +1288ms
kread: planted addr=0xffffff8003774ec0 -> pool=4096      ← 占位读的结果
L5 mm: leaked mm=0xffffff824f8cfbc0                      ← 拿到 mm ✓
L5 kread: data slot ... value=0xffffff824f8cfef0          ← mm+0x330
[spray] mm_struct leaked=0xffffff82c3199e00 +1595ms      ← 注意：变了一个！
kread: planted addr=0xffffff824f8cfef0 -> pool=0          ← *(int*)(mm+0x330) = 0
```

两条结论：

1. **`mm->owner` 在 0x330 处也是 0**（§82 里 0x408 也是 0）。
   本机这个 `mm_struct` 没有 memcg owner ⇒ **mm→task 的反向指针不存在**，
   这条路线（用可靠的 mm 泄漏换 task 地址）**作废**。
2. **每次写都会重新触发 spray，`last_mm_struct` 在同一个 run 里都会变**
   （`0xffffff824f8cfbc0` → `0xffffff82c3199e00`）。
   所以泄漏值必须"读到就立刻用"，不能跨写复用 —— 这解释了之前几次
   "mm 读出来的值不像指针"的困惑。

### 83.2 现在剩下的唯一路线：task 链表走查（贵）

`init_task.tasks` 链表是唯一"已知基址 + 能枚举 task"的结构，但：

* 一次跳 = 1 次写（读 `tasks.prev` 低半）；
* 判定候选是不是我们，要靠 **写 cred + 免费线程扫描**（+1 写）或者读 comm（+2 写）；
* 我们的主线程离链表尾可能有几十上百个任务 ⇒ 几十到上百次写 ✗。

### 83.3 值得先试的两件事（下一轮，都很便宜）

1. **8 字节读通道**：`/proc/sys/fs/file-max` 是 `proc_doulongvec_minmax` + 0644 世界可读，
   打印的是 **unsigned long**。若能定位它的 `data` 槽，一次写就能读 8 字节
   ⇒ 走查成本减半，而且 `tasks.prev` 一次读完（不用两半）。
   定位办法沿用 §74 的"槽位扫描 + 值判据"（把 `data` 指向 `&pid_max`，看是否打印 32768）。
2. **验证链表尾的创建时机**：既然每次写都会触发 spray（1.3–1.6 s），
   可以在 spray **开始前** fork 一个替身，让它在 spray 期间一直是尾？
   —— 不可控，但值得用"fork 后立刻读 `tasks.prev` 并同时打印两个值"来量化窗口。

### 83.4 现状与判断

L5 缺的**只是目标 `task_struct` 的地址**：
写、读、偏移、判据、HKIP 绕过机制（pid0 + cred）全都验证过；
`perf` 泄漏不可用、`mm->owner` 不存在、`tasks.prev` 窗口被 spray 冲掉。
剩余两条路（8 字节读 + 更快的走查、或让替身成为尾）都是**工程量**，
不是机制问题。
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
