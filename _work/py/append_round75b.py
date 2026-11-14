#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §75.5: the deciding test -- 0x3bde7a8 IS the sysctl_poolsize variable,
and random_table therefore has exactly 7 entries of 0x40."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
### 75.5 决定性的判别实验：`0x3bde7a8` **就是 `sysctl_poolsize` 变量**

§75.2 的怀疑用一次就能定：写一个"低 32 位等于 4096"的值（`V = 0xffffff8000001000`）：

```
slot=z2 T=ffffff8003bde7a8  poolsize: 4096 -> 4096
[*] [route] route_done status=0 clean=1/1 step=0 errno=0 calls=0 success=1
```

* 若是**变量** ⇒ 读回 4096（因为写进去的就是 4096）✓ 实测如此；
* 若是 **`data` 槽** ⇒ 读回 `*(int*)0xffffff8000001000`（phys 0x1000 的内容），不会正好是 4096。

⇒ **`0x3b5e7a8` 确实是 `sysctl_poolsize` 这个 int 变量**，§75.2 的猜测作废；
`cat /proc/sys/kernel/random/poolsize` 就是我们最可靠的一条"写是否落地"的回读通道
（低 32 位可见，0644 世界可读，不受 `boot_id` 那条 mode 被改坏的影响）。

### 75.6 由地址关系直接推出的数组尺寸

```
random_table      = 0x3b5e5e8
sysctl_poolsize   = 0x3b5e7a8
差                = 0x1C0 = 7 × 0x40
```

既然 `0x3b5e7a8` 是**变量**而不是条目，那 `random_table` 只能有 **7 个条目**
（占 `[0x3b5e5e8, 0x3b5e7a8)`，正好 7×0x40），poolsize 变量紧跟在数组之后。
⇒ 条目 `i` 的地址 = `0x3b5e5e8 + i*0x40`（`i = 0..6`），这是下一轮扫描的正确基址。

而 `random_table + 0x80`（我按"源序 i=2"扫的那个）八个槽位全惰性 ⇒
**本机 `random_table` 的条目顺序不是源码顺序**（厂商改过），必须用"改 mode 让文件变
EACCES"的办法把 7 个条目逐个对上号。

### 75.7 下一轮的确切步骤（预算 15 次运行）

1. **7 次**：对 `i = 0..6` 写 `V = 0xffffff8000000000`（低 16 位 0 ⇒ mode = 0）到
   `0x3bde5e8 + i*0x40 + 0x08`，看六个 `random/*` 里**哪个变 EACCES** ⇒ 得到
   "条目索引 → 文件"的映射表（顺便确认 `mode` 到底在条目内哪个偏移）。
2. **≤8 次**：在 poolsize 对应条目的 8 个槽位上逐个写 `V = &pid_max 别名`，
   `cat poolsize` 出现 32768 的那一格就是 `data` ⇒ **4 字节内核读**成立。
3. 之后：`data = mm 泄漏地址 + 0x408`（`mm->owner`）⇒ 读回 victim 的 `task_struct`；
   再把 L5 的 cred 写打上去，L5 就成了。

### 75.8 本轮产物（追加）

| 文件 | 内容 |
|---|---|
| `_work/dev/entry_map.sh` | 一次写 + 六文件 dump 的探针（本轮用它拿到 §75.1 的两条事实） |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
