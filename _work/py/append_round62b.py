#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §62.6: the kread's structural +8 side store, and what it implies."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
### 62.6 这个 kread 的结构性代价：读 A 必然写 A+8

`!child` 臂的两笔写是 `*(T) = V` 与 `*(V+8 | V+0x10) = T`；要读地址 A 就必须让
`T = ctl_table.data = A`，于是**第一笔把 A 写进去，第二笔把 T 写到 A+8**（`+0x08` 是常见分支，
`+0x10` 只在 `*(A+0x10) == node` 时出现）。所以：

* 读 `.data` 里的指针型字段通常**安全**（A+8 落在邻居字段，写进一个内核指针，往往只是"脏"）；
* 读 `task_struct`/`cred` 这类**稠密结构要挑偏移**：读 `&task->pid`(0x640) 会把 T 写到 0x648
  （stack canary！），读 `&task->cred`(0x800) 会把 T 写到 0x800 自己；
* 本轮 e 系列（`GLK_L5_ORACLE=0xffffff8003bde6f0`，即指回条目自身）跑了 5 次、
  8 次尝试/次，全部未落地 —— 而 o1（值取 `0xffffff80000000c2`，低端线性地址）一次就中。
  差别在**值**：`V = 0xffffff8003bde6f0` 时第二笔会写到 `entry+0x10 = maxlen/mode`，
  把 `maxlen` 变成一个巨大值（读的时候会撑爆 64 字节缓冲）；虽然本轮没观察到 panic，
  但这说明"值落在 `.data` 上"会把第二笔的破坏放大。

⇒ 下一轮挑读点要同时满足两条：**A+8 不是活数据**，且 **V 的第二笔落点也不是活数据**。
按这个标准，`sysctl_bootid` 的真数据（`0xffffff8003f6ac44`，读到的是 boot_id 本身）
和 `selinux_state` 一带的标量是最安全的候选。
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
