#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §69.7: --drain-wait is in; the numbers move but cross-run cache state
makes single-shot comparisons meaningless."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
### 69.7 `--drain-wait`：把 drain 排到 phase 3 之前

新加 `--drain-wait MS`（在 phase 2 与 phase 3 之间睡 MS 毫秒），这样
`unfreeze_partials()` 先跑完、victim slab 已经离开 frozen 链表，随后"把它降到
inuse==0"的那次 free 才可能走 discard 分支。

```
--drain-wait 0    round0: posix 112 -> 99   (掉 13)
--drain-wait 60   round0: posix  99 -> 98   (掉 1)
--drain-wait 200  round0: posix  99 -> 98   (掉 1)
```

**但这两组数字不能直接比**：`g_guarded` 让每轮的 prefill 留作 guard，
`posix_timers_cache` 的 slab 数在两次运行之间是**累积的**（99 → 146 → …），
所以"掉 13 / 掉 1"混着跨运行状态，不能当成 phase 3 的判据。

下一轮必须把判据做干净，二选一：

1. **每个配置都冷启**（`adb reboot`，约 45 s），只跑 `--rounds 1`，取
   `posix X -> Y` 的差；`Y-X == -(1 + msf_chunks)` 才说明 victim slab 也被丢了；
2. **跑足够多轮看稳态**（例如 `--rounds 8`，只看第 4 轮以后每轮的掉幅），
   前提是 guard 的累积在几轮后进入线性区。

### 69.8 本轮小结

* 拿到 `--msf-chunks` / `--drain-wait` 两个新旋钮，并且**证明**了
  "只做 phase 3 ⇒ 一个 slab 都不丢"（这是本轮最硬的一条）；
* 29 对齐的 prefill（2059）不改变结论 ⇒ 不是 slab 相位问题；
* 8 组参数扫描 + 3 组 drain-wait，全程 `--target addr:0x1` 不崩 ⇒ 免费迭代成立；
* 下一步就是上节那两条"把判据做干净"的做法，然后才谈命中。
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
