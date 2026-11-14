#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §74: the ctl_table slot scan with the working write -- boot_id's
handler ignores table->data (kread channel dead), and 0x3bde7a8 controls the
poolsize value."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §74 第 74 轮：写原语稳定了，但 `boot_id` 那条 kread 通道被厂商堵死

### 74.1 写原语的稳定性再确认（本轮 ~12 次运行）

`GLK_SIGKICK=1 GLK_SHIFT=4`、无 `GLK_DRIVE` 的配方在本轮十余次运行里，
凡是日志里出现 `success=1` 的，写都真的落地；出现 panic 的那几次，
`success` 行都还没打印（链在 `+0x1f8` 上断了）。
⇒ **`success` 可以当落地判据用**，这条从上一轮的两次样本变成了十余次样本。

### 74.2 `ctl_table` 槽位扫描（全部用 success=1 的有效写入）

对 boot_id 的条目（`entry = 0xffffff8003bde6f0`）逐槽写入 `V = init_cred 别名`：

| 槽位 | 结果 | 判读 |
|---|---|---|
| +0x08 | `cat boot_id` → EACCES | `maxlen`+`mode`（已知） |
| +0x10 | panic | `child` 或 `proc_handler` |
| +0x18 | panic（success=1 后崩） | 同上另一个 |
| +0x30 | panic（未打印 success） | `procname`（`strcmp` 解引用野指针） |
| +0x00 | **落地但无变化** | 惰性 |
| +0x20 | **落地但无变化** | 惰性 |
| +0x28 | **落地但无变化** | 惰性 |
| +0x38 | **落地但无变化** | 惰性 |

关键：后四个槽位**都确认 `success=1`（写真的进了内存）**，而 `boot_id` 的读数一点没变
⇒ **Huawei 的 boot_id `proc_handler` 不读 `table->data`**（或读的是别处），
所以 §62 那条"改 `.data` 换取 16 字节内核读"的通道**在本机不成立**。
这也解释了 §62 里"重定向后读到的是 ctl_table 条目附近的稳定内存"那种似真似假的现象。

### 74.3 意外收获：`0xffffff8003bde7a8` 控制 `poolsize` 的读数

按"同一 `struct ctl_table` 类型 ⇒ 同一随机置换"的思路，去扫 `poolsize` 条目
（假设在 `entry + 0x80`）的候选槽位，用 `cat /proc/sys/kernel/random/poolsize` 当判据：

```
slot=0xffffff8003bde770  poolsize: 4096 -> 4096
slot=0xffffff8003bde790  poolsize: 4096 -> 4096
slot=0xffffff8003bde798  poolsize: 4096 -> 4096
slot=0xffffff8003bde7a8  poolsize: 4096 -> 58214608      ← V=0xffffff80037848d0
slot=0xffffff8003bde7a8  poolsize: 4096 -> 58213960      ← V=0xffffff8003784648
```

两个读数分别是 **`0x037848d0` = low32(V)**、**`0x03784648` = low32(V)** ⇒
写 `0xffffff8003bde7a8` 就是直接写 `sysctl_poolsize` 这个 int 变量本身
（`/proc/sys/kernel/random/poolsize` 是 0644 世界可读）。

这条不是"读内核内存"，但给了我们一个 **可写 + 可读的 sysctl 对**：
* 写侧：值写把任意"可写地址"塞进去（低 32 位可见）；
* 读侧：`cat poolsize` 立刻看到 —— **一个不依赖 `boot_id`、不怕 mode 被改坏的落地探针**。

### 74.4 现状与下一步

* ✅ 写原语（值写）稳定、有 `success` 判据、有 `poolsize` 这条廉价回读；
* ❌ 通用 kread 仍然没有：`boot_id`/`uuid` 的 handler 不认 `data`，
  而 `poolsize` 的 `data` 槽位还没定位（我们打中的是变量本身）。
* ❌ `child_task` 仍是错的，L5 的 cred 写虽然落地但打在了别人的 task 上。

下一步优先级：

1. **定位 `poolsize` 条目的 `data` 槽**：把 `entry_pool + 0x00/0x10/0x18/0x20/0x28/0x30/0x38`
   逐个写 `&pid_max 别名`，看 `cat poolsize` 是否变成 32768 —— 一旦命中，
   我们就有 **4 字节任意读**（`proc_dointvec` 认 `data`）。
2. 有读之后：`mm->owner`（`0x408`）或 `init_task.tasks`（`0x538`）拿到 victim 的真
   `task_struct`，再跑 L5。
3. 或者先用 `poolsize` 当探针，把"写落地"从 50% 提到更高（换 shift/重试策略）。

### 74.5 本轮产物

| 文件 | 内容 |
|---|---|
| `_work/dev/slot_scan2.sh` / `pool_scan.sh` | 两个槽位扫描器（前者判 boot_id，后者判 poolsize） |
| `ghostlock-app/.../cve_2026_43499_backend.cpp` | 已回退到 f01367cc 的干净状态（清理死代码的尝试弄坏了语法，放弃） |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
