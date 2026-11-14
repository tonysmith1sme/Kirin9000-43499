#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §75: random_table entry mapping attempt -- the assumed stride/order is
wrong, and poolsize/write_wakeup_threshold end up sharing a value."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §75 第 75 轮：`random_table` 条目映射没对出来，但拿到两条硬事实

### 75.1 探测结果

用 `_work/dev/entry_map.sh`（写一次 → 立刻 dump `random/` 下六个世界可读 sysctl）：

| 目标（别名） | 值 | 结果 |
|---|---|---|
| `random_table+0x08` = `0xffffff8003bde5f0` | `sysctl_bootid 别名` | 落地；`boot_id` 后 8 字节变成 **T 本身**（`…-f0e5-bd0380ffffff`） |
| 同上 | `0xffffff8000000000` | 落地；`poolsize` `-904400076 → 1123016315` |
| `random_table+0x10` = `0xffffff8003bde5f8` | `sysctl_bootid 别名` | **panic** |
| `random_table+0x80+{0x00,0x08,0x10,0x18,0x20,0x28,0x30,0x38}` | `sysctl_bootid 别名` | 八个槽位**全部落地、全部无变化**（含之前漏掉的 `+0x08`） |

两条硬事实：

1. **`sysctl_bootid` = off `0x03eeac44` 再次被证实**：`V = sysctl_bootid 别名` 时，
   第二笔 `*(V+8) = T` 正好写进 `sysctl_bootid[8..16)`，`boot_id` 读数里能看到 **T 的字节**
   （`f0 e5 bd 03 80 ff ff ff` = `0xffffff8003bde5f0`）。这给了我们一条
   "**把任意 8 字节常量写进 boot_id 尾部**"的通道（写入值 = T，一个地址）。
2. **`random_table + 0x80` 不是 poolsize 的条目**（八个槽位全惰性），
   所以"`random_table` 起、步长 0x40、源序 boot_id/uuid/poolsize/…"这套假设在本机不成立。

### 75.2 一个反常现象：poolsize 与 write_wakeup_threshold 共享同一个值

```
BEFORE: poolsize=[-904400076]  write_wakeup_threshold=[-904400076]
```

两者同时显示同一个污染值 ⇒ 我们早先对 `0xffffff8003bde7a8` 的写，
影响的不止一个 sysctl。结合 §74.3（写那里会 echo low32(V)），最可能的解释是：
**`0x3bde7a8` 不是一个普通 int 变量，而是某个 `ctl_table` 条目里被两个 handler
共同引用的字段**（或者是 `data` 槽本身，于是 `*data` 读到的是我们写进去的指针低 32 位——
这也解释了 §74.3 的"echo"）。

⇒ 也就是说 §74.3/§74.6 里"直接写到了 `sysctl_poolsize` 变量"的判读**可能是错的**。
这条要先证伪/证实，否则后面所有推断都建在沙子上。

### 75.3 下一步（先证伪 §75.2，再谈读）

1. **判 `0x3bde7a8` 到底是变量还是 `data` 槽**：
   写一个"低 32 位 = 4096"的值（例如 `0xffffff8000001000`）：
   * 若是**变量** ⇒ `poolsize` 读回 4096；
   * 若是**`data` 槽** ⇒ `poolsize` 读回 `*(int*)0xffffff8000001000`（phys 0x1000 处的内容）。
   两种结果完全不同，一次就能定。
2. 若确认是 `data` 槽，那它属于哪个条目？用"写 `mode` 候选槽让文件变 EACCES"的
   办法把六个条目逐个定位（每次用 `V = 0xffffff8000000000`，低 16 位为 0 ⇒ mode=0）。
3. 定位到 poolsize（或 uuid/entropy_avail）条目的 `data` 槽之后，
   把它指向任意地址 ⇒ **4 字节内核读**；再用 `mm->owner`（`0x408`）取 victim 的真
   `task_struct`，L5 的 cred 写才打得中。

### 75.4 本轮产物

| 文件 | 内容 |
|---|---|
| `_work/dev/entry_map.sh` | 一次写 + 六文件 dump 的映射探针 |
| `_work/dev/pool_scan.sh` | 任意 (V,T) 的 poolsize 判据扫描器 |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
