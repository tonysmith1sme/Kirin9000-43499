#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §69: the 98260 reclaim sweep — the harness already implements the
phase-1/2/3 plan, the free loop really is free, and the net slab accounting
shows where the gap is."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
## §69 第 69 轮：98260 回收扫描 —— 免费是真的，命中还没有

### 69.1 先修正 README 的滞后

`work/timer-98260/src/timer98260.c` 里 **已经实现**了 README §2.1.1 提的那套
"先离场再变空"的舞蹈，而且比 README 写得更细（源码 1856-1886 行）：

```
phase 1  删 victim slab 里的第一个对象          -> 该 slab 首次 free，被冻结挂到 cpu_partial
phase 2  14 个间隔 116 对象的 chunk（各 58 个）  -> 空出 14 个互不相邻的 slab，
                                                 同时把 ≥13 次 freeze 排进队列，触发 unfreeze_partials
phase 3  删 victim slab 剩下的对象              -> 最后一次 free 走 __slab_free 的 discard 分支
```

以及两条配套：`groom_pageblocks()`（用 dup2 撑 fdtable 偷 order-4/5/6 UNMOVABLE
pageblock，把页块标签改成 UNMOVABLE）和 `--pre-pressure`（discard 之前先抽干
MOVABLE 的 order-0 池 + pcp，让 discard 后的匿名缺页只能下潜到
`free_area[1][MOVABLE]` —— 因为本机 `can_steal_fallback()` 不会重标 pageblock，
被丢弃的 slab 页只能回到那条链表）。

⇒ 现在不是"缺机制"，而是**缺一个能看见 victim slab 到底有没有被丢弃的判据**。

### 69.2 净账本（本轮最有用的观测）

`--rounds 5 --tail 800 --pre-pressure 4000`：

```
round0  slab[zombie] slabs=112  (active=3248 = 112*29)   window posix 112 -> 98
round1  slab[zombie] slabs=156                            window posix 156 -> 145
round2  slab[zombie] slabs=200                            window posix 200 -> 188
round3  slab[zombie] slabs=244                            window posix 244 -> 235
round4  slab[zombie] slabs=287                            window posix 287 -> 275
```

三点：

1. **每轮开始时 cache 是 100% 满的**（`active == objs == slabs*29`，逐个对得上），
   所以 phase 1 的前提（victim slab 满）成立；
2. 窗口内只丢 **11–14** 个 slab；phase 3 应该再丢 1 个（victim），但从计数上看不出来
   —— 和 14 个 chunk slab 混在一起，**没有逐 slab 判据**；
3. 每轮结束后 slab 数反而 **+44**：`free_prefill()` 里 `g_guarded` 分支是刻意的
   （上一轮的 prefill 留作"上下 guard"，防止空 slab 与邻居合并成高阶块），
   所以 cache 单调增长（112→287）。这是设计，不是 bug。

### 69.3 扫描结果（全部 miss，设备一次没崩）

| 配置 | 窗口 | 结果 |
|---|---|---|
| `--pre-pressure 5000` | posix 112→98 | miss |
| `--pre-pressure 20000` | posix 112→98 | miss |
| `--stage-ms 2` | posix 112→98 | miss |
| `--msf-stages 32 --stage-ms 4` | posix 112→98 | miss |
| `--refill 0` | posix 112→98 | miss |
| `--drain 8 --pre-pressure 8000` | posix 113→99 | miss |
| `--tail 1500 --spray 20000 --msf-stages 24 --stage-ms 20 --pre-pressure 8000` | posix 200→188 | miss |
| `--pre-pressure 60000`（MemFree 掉到 660 MB） | posix 112→98 / 156→145 | miss |

**`--target addr:0x1` 全程不崩**、uptime 连续 ⇒ 8 组配置、二十多轮、**零代价**。
这条"免费迭代"从上一轮的理论变成了本轮的实证，是这个方向最大的工程优势。

### 69.4 唯一可量化的短板：`msf` 介质交付不足

每轮日志：`msf socks=400 (joined=… want=400) … msf got=271…397`，
而 `kmalloc256 slabs 183 -> 183 / 189 -> 190` **几乎不动**。
即"用多段 kmalloc-256 free 去触发 discard"这条腿**没有按预期交付**
（want 800 只到 ~300，且 kmalloc-256 的 slab 数不涨反平）。
而 `posix 112→98` 说明 posix 侧的 14 个 chunk slab 确实被丢了。

⇒ 下一轮的两个具体动作：

1. **给 phase 3 做逐 slab 判据**：在 shell 侧量
   `/proc/slabinfo | grep posix_timers_cache` 的 slabs 数，**只跑一个 round**，
   并在 `--tail` 之后取数；把 `msf_chunks` 设 0（当前没有 CLI，需要加一个
   `--msf-chunks`）就能让"唯一可能被丢的 slab"只剩 victim 那一个 —— 丢 1 = phase 3 成立。
2. **修 msf 交付**：`joined` 与实际 `got` 的差说明"预建 socket 池 + 分批 free"
   在 CPU/RCU 归属上没对上；改成"在 CPU5 上建、在 CPU5 上关"，并按 `got` 而不是
   `want` 推进阶段。

### 69.5 本轮产物

| 文件 | 内容 |
|---|---|
| `_work/dev/sweep98260.ps1` | 8 组配置的自动扫描器（用 uptime 判"是否真重启"） |
| `_work/dev/t98260` | harness（本轮已推设备并跑完 8 组、20+ 轮） |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
