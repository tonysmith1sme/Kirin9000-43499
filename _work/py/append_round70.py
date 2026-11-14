#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §70: --drain-wait makes phase 3 discard the victim slab (cold-boot
measurement), and the remaining grab failure is a migratetype mismatch."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §70 第 70 轮：victim slab **确实被丢弃了** —— 卡点变成 migratetype 不匹配

### 70.1 冷启逐配置测量（`--rounds 1`，每次 `adb reboot`）

| 配置 | 窗口 | 掉幅 |
|---|---|---|
| `--msf-chunks 14 --drain-wait 0` | posix 81 → 67 | **−14** |
| `--msf-chunks 14 --drain-wait 80` | posix 68 → 67 | **−1** |
| `--msf-chunks 14 --drain-wait 300` | posix 68 → 67 | **−1** |

关键在**基线位置**：`slab_line_fd()` 取基线是在 **phase 3 之后**（源码 1926 行）。
所以：

* `drain-wait 0`：14 个 chunk 的 discard 落在基线之后 ⇒ 看到 −14；
* `drain-wait 80/300`：phase 2 的 14 次 freeze 在 sleep 期间就被处理、14 个 chunk slab
  在**取基线之前**已经丢完；基线之后只剩 1 个 slab 被丢 ⇒ **那 1 个就是 victim slab**。

⇒ 上一轮"phase 3 一个 slab 都没丢"的结论要**限定条件**：
**只有在把 drain 排到 phase 3 之前（`--drain-wait`），victim slab 才会被丢弃**。
这解释了为什么 `--msf-chunks 0` 永远是 0：没有 14 次 freeze 就没有 `unfreeze_partials()`，
冻结 slab 永远不进 discard 分支。

### 70.2 页面已经被丢弃，但抓不到

丢弃成功后，把 grab 侧一路加到极限仍然 miss：

```
--drain-wait 80 --pre-pressure 120000 --spray 30000 \
  --msf-stages 24 --stage-ms 40 --tail 1200 --target addr:0x1
  round0: pre-pressure anon pages=120000      (MemFree 1.85 GB → 600 MB 被吃掉)
  round0: 192ms window: posix 68 -> 67       ← victim slab 丢了
  round0: final burst need=64 got=0 … anon 150000
  oracle unchanged                            ← 但我们的页没拿到它
```

150 000 个匿名页（600 MB）都抢不到那个刚被丢弃的 order-1 块。

### 70.3 原因：migratetype 不匹配（这是本轮的结构性结论）

`__free_one_page()` 用 `get_pfnblock_migratetype()` 决定"丢弃的 slab 页回到哪条 free list"，
而本机 `can_steal_fallback()` 被厂商改过、**永远不会重标 pageblock**。于是：

* slab 页由 `new_slab()` → `alloc_pages(order, gfp_migratetype(GFP_KERNEL))` 得来，
  `GFP_KERNEL` 的 migratetype 是 **UNMOVABLE**；
* 所以 victim slab 被丢弃后回到 **`free_area[1][UNMOVABLE]`**；
* 而**匿名缺页是 MOVABLE**：`__rmqueue_smallest(0, MOVABLE)` 只会依次看
  order-0/1/2… 的 **MOVABLE** 链表，**永远看不到 UNMOVABLE 的那一条**。

⇒ `--pre-pressure`（抽干 MOVABLE order-0 池）方向是错的：它让匿名缺页更努力地找
MOVABLE，但目标根本不在 MOVABLE 上。README 里"被丢弃的页会回到
`free_area[1][MOVABLE]`"这句前提（基于"slab 页来自 MOVABLE pageblock"）在本机不成立。

### 70.4 修正后的 grab 方案：换成 order-1 **UNMOVABLE** 且内容可控的介质

只有 UNMOVABLE 的 order-1 分配才会命中这条链表。而"内容可控"这一条把选项缩到很小，
但**有一个很干净的解**：

* `kmalloc-256` 是全机唯一 order-1 的通用 kmalloc（32×256 = 8 KiB）；
* UAF 节点在 `k_itimer + 0x78`，所以需要写死的三个 qword 位于
  **对象内 0x78 / 0x80 / 0x88**，全部落在**同一个 256 字节对象**里
  （0x78..0x90 < 0x100）；
* 因此只要"每个 kmalloc-256 对象在 0x78/0x80/0x88 处都是 (0,0,T)"，
  **无论受害者落在哪个对象槽位都成立** —— 又回到 98260 原有的"payload 与 slot 无关"性质。

剩下的问题只有一个：**怎么用 uid 2000 造出大量内容可控的 kmalloc-256 对象**
（README §2.1.2 已把常见路子排除：SysV msg ENOSYS、add_key EACCES、setxattr 不进该 cache）。
harness 里的 `msf`（"msf socks"）就是在做这件事，但日志显示交付不足
（`want 400/800`，`got 250-397`，且 `kmalloc256 slabs` 不涨反平）。
下一轮应当**先把 msf 这条腿的交付修好**（它的 got 计数就是判据），再用
`--drain-wait` 的组合去命中。

### 70.5 本轮产物

| 文件 | 内容 |
|---|---|
| `_work/dev/cold_measure.ps1` | 冷启逐配置测量器（每个配置一次 `adb reboot` + `--rounds 1`） |
| `work/timer-98260/src/timer98260.c` | 已含 `--msf-chunks` / `--drain-wait` |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
