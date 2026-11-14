#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §66: the leaf-vs-value asymmetry and the consolidated strategy."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §66 第 66 轮小结：leaf 形状必崩、value 形状不崩也不落地

### 66.1 一条稳定的经验规律（本轮 4 次验证）

| 形状 | 目标 | 观察 |
|---|---|---|
| **leaf**（`{pc=(T-8)|1, 0, 0}`） | `task->comm`（p1/p2/z1）、`panic_on_oops`（po1） | **4/4 第一笔就 panic** |
| **value**（`{pc=V, right=0, left=T}`） | `&task->cred`、`&task->pid`（c2 等） | 16 次尝试**不崩也不落地** |

两者的差别不在目标而在**臂**：leaf 走 `!tmp` 分支（`__rb_change_child(node, NULL, …)`），
value 走 `!child` 分支（`tmp->__rb_parent_color = pc` 那笔写）。

合理解释：**value 臂在盖章没命中时链根本走不到 erase**（死在 `+0x1f8` 之前或被
`RB_EMPTY_NODE()` 短路），所以既不落地也不崩；**leaf 臂会让链照常跑到 `rb_erase`**，
而这时用的是链上**真实的** waiter（`pc` 是偶数=BLACK ⇒ 进 `__rb_erase_color`），
于是走到我们改过的内存上就崩（§64 里那个 ASCII "f_01234" 的野指针就是这个）。

⇒ 对 L5 的含义：**leaf 臂不能用来做"零写"探针**（它把链推到会崩的位置），
而 value 臂虽然安全，却拿不到"是否落地"的信号。这条是六轮里最接近"可操作结论"的一条。

### 66.2 六轮下来的能力盘点（诚实版）

| 前置条件 | 状态 |
|---|---|
| 触发（`CMP_REQUEUE_PI → EDEADLK`） | ✅ 确定 |
| 盖章命中（stamp 覆盖到 `pi_blocked_on` 指向的帧） | ⚠️ 偶发（成功：s4/o1/m1/u1；失败：其余 30+ 次） |
| 失败不致命 | ❌ **仍是最大障碍**：4 次 leaf 尝试 4 次 panic，`panic_on_oops` 清不掉 |
| 任意地址 8 字节写（value 臂） | ⚠️ 只在 `.data` 目标上见过成功（o1 的 `boot_id` 内容改写） |
| task 相对写（`cred`/`pid`） | ❌ 16 次全 miss，且无观测手段 |
| kread（`ctl_table.data` 重定向） | ❌ 布局 `__randomize_layout`，`data` 槽位未定位 |

### 66.3 下一步建议（换轨）

继续在这条 futex-PI 原语上打磨的边际收益已经很低。建议下一轮直接评估仓库里另一条
写原语 **CVE-2026-98260**（`release_task()` 里的 `rb_erase`，见 `work/timer-98260/`）：

* 它不依赖 pselect 盖章与 PI 链，触发链更短；
* 若它能稳定落地，§60 的 L5 方案（`task->pid=0` + `cred=&init_cred`）可以原样搬过去，
  因为那一套只依赖"任意地址 8 字节指针写"这一件事。

在切换前，先花一轮把 `timer-98260` 的现状读清楚（`work/timer-98260/` 下的
`payload_model.py`、`REPORT*.md`），确认它在本机到达过哪一步。
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
