#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §70.7: the grab now forces fresh order-1 slabs (new 19-23), still a
miss; the pageblock label is the remaining unknown and is not observable."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
### 70.7 grab 已经真的在 `new_slab()` 了，还是没摘到

按 §70.6 的方向把 grab 的数量拉满：

```
--msf-pre 3000 --msf-slabs 200 --msf-stages 24 --stage-ms 20 --drain-wait 80
  round0: window posix 68 -> 67, kmalloc256 slabs 186 -> 209 (new 23), msf got=2397

再加 --groom 2（100 MiB order-3 skb 抽干 UNMOVABLE 高阶 + dup2 偷 order-4/5/6 重标）：
  round0: window posix 68 -> 67, kmalloc256 slabs 192 -> 211 (new 19), msf got=2187
  round1: msf got=0   （2400 个对象的预算在 round0 就花完了）
```

两条都成立：

* **victim slab 被丢弃**（`posix 68 -> 67`，基线之后只丢这 1 个）；
* **grab 真的走了 `new_slab()`**（`new 19/23`，之前一直是 `new 0`）——
  也就是真的向 buddy 要了 order-1 UNMOVABLE 页。

仍然 miss ⇒ 唯一剩下的未知量是 **victim 那张 slab 页的 pageblock 标签**：
若它当初是从 MOVABLE pageblock 上"fallback 借来"的（order-1 请求够不到
`can_steal_fallback` 的 order≥4 门槛，所以借来也不会重标），丢弃后就回到
`free_area[1][MOVABLE]`，而 `new_slab()` 的 UNMOVABLE 请求**永远看不到那一条**。

这个标签从用户态**没法直接读**：`/proc/pagetypeinfo` 与 `/proc/buddyinfo`
在本机都是 `Permission denied`（SELinux），只有 `/proc/slabinfo` 可读。

⇒ 下一轮要先解决"标签怎么验"的问题，两条备选：

1. **间接验证**：先用 `--pre-pressure` 把 MOVABLE 的 order-1 也吃干净，再让 prefill
   分配 posix slab；如果这时 `msf` 的 `new N` 明显上升（说明 slab 页只能来自
   UNMOVABLE/被重标的页块），而命中率从 0 变正，就反证标签假设；
2. **强制 slab 页来自被重标的页块**：在 `--groom 2` 之后、prefill 之前，
   放一段"只分配 order-1 UNMOVABLE 小对象"的热身，把 stolen pageblock 的余量先吃掉，
   确保 prefill 的 slab 页落在那个被重标过的页块里。

另外注意 `msf` 预算：`msf got=0` 在 round1/2 出现，说明 2400 个对象是**一次性**的，
多轮实验必须每轮重建（或把预算按轮数切分），否则第 2 轮起就没有 grab 了。

### 70.8 本轮结论一句话

**回收链的前三段都通了**（phase 3 丢弃 ✓、页回到 order-1 空闲链表 ✓、grab 真的
`new_slab()` ✓），**只差"页在哪条 migratetype 链表上"这一条无法从用户态观测**。
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
