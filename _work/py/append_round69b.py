#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §69.6: --msf-chunks isolation proves the victim slab is never
discarded (phase 3 alone discards 0 slabs)."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
### 69.6 决定性实验：`--msf-chunks 0` —— phase 3 **一个 slab 都没丢**

新加了 `--msf-chunks N`（原来只有内部默认 14，没有 CLI）。关掉 phase 2 之后，
"唯一还可能被丢弃的 slab"就只剩 victim 那一个，于是 posix 的 slab 计数变成
phase 3 的逐 slab 判据：

```
--msf-chunks 0
  round0: posix 112 -> 112     ← 一个都没丢
  round1: posix 184 -> 184
  round2: posix 256 -> 256

--msf-chunks 14
  round0: posix 112 -> 98      ← 正好 14
  round1: posix 156 -> 145
  round2: posix 200 -> 188
```

⇒ **victim slab 从来没有被"变空并丢弃"**。两个数字都干净可解释：

* `0`：phase 1 把 victim slab 冻结在 `cpu_partial` 上，没有 ≥13 次 freeze 就不会
  `unfreeze_partials()`，冻结 slab 永远不会被 discard；
* `14`：丢掉的 14 个正好是 14 个 chunk slab（每个 chunk 空掉一个 slab），
  victim slab 仍然不在其中。

说明"空掉 victim slab 的那一次 free"没有落在 discard 分支上。按 SLUB 规则只剩三种可能：

1. victim slab 里还剩 1 个对象（slab 相位与 `prefill=2048` 的假设不符 ——
   `2048 = 70*29 + 18`，所以 victim slab 跨越 prefill 最后 18 个 + push[0..10]；
   phase 3 删的是 prefill[PN-29..PN-1] 与 push[1..28]，理论上覆盖，但若
   `push[0]` 实际落在**上一块**（prefill 的最后一块未满 29）就会漏掉一个）；
2. victim slab 被 `unfreeze_partials()` 解冻时 inuse>0，之后那次"降到 0"的 free
   因为 `nr_partial < min_partial(5)` 被挂到 partial 而没有 discard；
3. 解冻顺序：phase 1 的 freeze 与 phase 3 的 free 都走 RCU，批次顺序不保证，
   可能 phase 3 的 free 先落地（此时 slab 仍冻结）→ 冻结期内降到 0 →
   之后解冻时 `!slab->inuse` 本应 discard …… 所以这条若成立，观察值就不该是 0。

按可能性，**第 1 条最值得先验**：把 `prefill` 改成 `prefill ≡ 0 (mod 29)` 附近
（例如 2048→2030 或 2059），让 victim 明确落在"全新 slab 的第 1 个对象"上，
再跑 `--msf-chunks 0`。若那时 posix 掉 1，就说明相位假设是唯一的问题。

命令（下一轮直接跑）：

```sh
# 先算 29 的整数倍，再 +1 让 push[0] 成为新 slab 的第 1 个对象
t98260 --slide <slide> --rounds 2 --target addr:0x1 --msf-chunks 0 --prefill 2059
t98260 --slide <slide> --rounds 2 --target addr:0x1 --msf-chunks 0 --prefill 2030
```
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
