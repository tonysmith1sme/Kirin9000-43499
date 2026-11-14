#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §70.6: correction -- the harness already targets
free_area[1][UNMOVABLE] via the IPv6 multicast source filter medium, so the
migratetype explanation is wrong; the real gap is the grab's timing/quantity."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
### 70.6 更正：§70.3/70.4 的 migratetype 结论是错的

重新读 harness 源码，它**早就对准了 UNMOVABLE 那条链表**：

```c
/* 776 行附近 */
 * free_area[1][UNMOVABLE] -- the list the kmalloc-256 spray reads.

/* 1110 行附近（介质说明） */
 *  IPv6 组播源过滤（MCAST_MSFILTER）: 8 + 15*16 = 248 字节 => kmalloc-256
 *  实测 kmalloc-256 = 256 B / 32 objs / 2 pages，即 order-1，
 *  与 posix_timers_cache 几何一致。被丢弃的 victim slab 落到
 *  free_area[1][UNMOVABLE] 头部，下一次 kmalloc-256 slab 分配就把它拿走
 *  （add_to_free_list() 是 list_add，LIFO），不合并、不下潜。
```

也就是说：介质选对了（MCAST_MSFILTER → kmalloc-256，order-1 UNMOVABLE，
内容可控，且节点需要的三个 qword 都落在同一个 256 字节对象里 ⇒ 与 slot 无关），
目标链表也选对了。**"落地页要找 UNMOVABLE order-1"这件事不是问题。**

真正剩下的只有一件事：**grab 的时机与数量**。
日志里 `msf socks=400 (joined=800 want=400) … msf got=250/271/346/397`，
而 `kmalloc256 slabs 183 -> 183 (new 0)` —— 说明这些 grab 分配**没有触发新的
kmalloc-256 slab 分配**（`new 0`），也就没有走 `new_slab() → alloc_pages(order 1)`，
自然不会去摘那条链表头。

⇒ 下一轮的正确目标：让 grab 阶段**必须新开 slab**。现在 `msf got` 的那些对象
是在已有 slab 的空闲槽里拿的（`new 0` 证明了这一点），所以要先把 kmalloc-256 的
**空闲槽抽干**（预分配 + 不释放），再让 grab 去 `new_slab()`；判据就看
`kmalloc256 slabs … (new N)` 里的 `N > 0` 是否与 victim discard 同轮出现。

同时保留本轮的正结果：**`--drain-wait` 让 phase 3 真的丢掉了 victim slab**
（冷启测量 `68 -> 67`，那一 1 个就是它）。所以现在的链条是：
phase 3 ✓ → 页回到 `free_area[1][UNMOVABLE]` ✓ → **就差 grab 真的 new_slab()**。
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
