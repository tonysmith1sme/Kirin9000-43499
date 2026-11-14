#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §74.6: kallsyms gives random_table / sysctl_poolsize / sysctl_bootid;
the assumed poolsize entry index is wrong, and the entry->file mapping is the
next step."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
### 74.6 kallsyms 给了 `random_table`，但条目索引假设是错的

```
python _work/py/symlook.py name random_table sysctl_poolsize sysctl_bootid
  random_table     = 0x1ffffff8023b5e5e8   → image off 0x03b5e5e8   → 别名 0xffffff8003bde5e8
  sysctl_poolsize  = 0x1ffffff8023b5e7a8   → image off 0x03b5e7a8   → 别名 0xffffff8003bde7a8
  sysctl_bootid    = 0x1ffffff8023eeac44  → image off 0x03eeac44  → 别名 0xffffff8003f6ac44
```

`sysctl_bootid` 与 §59 实测吻合 ✓；`sysctl_poolsize` 正是我们上一轮"echo"到的那个 int 变量 ✓
（差 `0x1C0` = 7×0x40，一度让我误以为 `random_table[7]` 就是 poolsize 条目）。

于是按"poolsize 大概是 `random_table[2]`（`0x3b5e668`），槽位 +0x00/+0x10/+0x18/+0x20/+0x28/+0x30/+0x38
逐个写 `sysctl_bootid 别名`、看 `cat poolsize` 是否变成 boot_id 前 4 字节"去扫：

```
0x3bde668  poolsize 4096 -> 4096  (success=1)
0x3bde678  poolsize 4096 -> 4096  (success=1)
0x3bde680  poolsize 4096 -> 4096  (success=1)
0x3bde688  poolsize 4096 -> 4096  (success=1)
0x3bde690  poolsize 4096 -> 4096  (success=1)
0x3bde698  poolsize 4096 -> 4096  (success=1)
0x3bde6a0  poolsize 4096 -> 4096  (success=1)
```

**七个槽位全部落地、全部无变化** ⇒ `0x3b5e668` 不是 poolsize 的条目，
或者说 `random_table` 的条目步长/顺序与假设不同（§63 里"写 0x3bde6f8 让 boot_id 变 EACCES"
对应 `random_table + 0x110`，既不是 0x40 的整数倍，也不在 +0x08 上）。

### 74.7 下一步（先做映射，再谈读）

**把"条目索引 → 文件"的映射做出来**：对 `i = 0..7`、在 `random_table + i*0x40 + s`
（`s ∈ {0x08, 0x10, 0x18}`，这些是 §63/§74.2 里表现出"改 mode 会让文件变 EACCES"的候选）
各写一次，然后挨个 `cat` `random/{boot_id,uuid,poolsize,entropy_avail,urandom_min_reseed_secs,write_wakeup_threshold}`，
记录**哪个文件变成 EACCES**。有了这张表：

1. 就能定位 poolsize（或 uuid）条目的 `data` 槽；
2. 把 `data` 指向任意地址 ⇒ `cat` 得到 4 字节内核读（`proc_dointvec` 认 `data`）；
3. 有了 4 字节读，就能走 `mm->owner`（`0x408`）拿到 victim 的真 `task_struct`，
   把 L5 的 cred 写打对目标。

（本轮已把 `_work/dev/pool_scan.sh` 做成可直接扫任意 (V, T) 的工具。）
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
