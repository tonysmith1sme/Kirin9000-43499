#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §61.10: correction -- cell s4 (GLK_SHIFT=4) DID land and survived;
the earlier "s2/s4 panicked" reading came from a NUL-padded log parse bug."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
### 61.10 更正 + 本轮最重要的正结果：`GLK_SHIFT=4` 落地过一次（且没 panic）

§61.2 把 s2/s4 记成“panic”是**错的**，原因是解析 bug：F2FS 预分配让
`/data/local/tmp/matrix.log` 里出现大段 `\0` 填充，`Where-Object { $_ -match "^CELL <tag> " }`
这种**行首锚定**匹配就再也匹配不上，于是所有单元都被记成 `NORECORD`。
把文件按字节读出来、去掉 `\0` 再筛，真实记录是：

```
CELL s4 rc=1 LANDED after=2b000000-80ff-ffff-b30e-63778acbf2b2 last=T+12349ms \
  envs=[GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_RELEASE_PIPE=1 GLK_FAKE_TOP=1 GLK_ONE_CALL=1 \
        GLK_NO_FALLBACK=1 GLK_TASK_OWNER=1 GLK_ONE_SHOT=1 GLK_DRIVE=1 GLK_ARM_CHILD=1 GLK_SHIFT=4]
```

含义有三点，都是本轮的硬进展：

1. **§59 之后第一次落地**：`boot_id` 的首 8 字节变成 `2b 00 00 00 80 ff ff ff`
   = `0xffffff800000002b`，正是该单元的 `V`（`ffffff80000000` + `0x2b`）。
2. **这次运行没有 panic**：`rc=1`、`last=T+12349ms`（两次 attempt 都跑满），
   说明存在“**落地且存活**”的形状 —— 这正是 L5 需要的。
3. 与 §59 的唯一区别是 **`GLK_SHIFT=4`**（§59 用的是默认 `-2`）。

⇒ 结论：**`GLK_SHIFT=4` 是迄今唯一验证过“落地 + 存活”的盖章几何**。
之前 §61.2/§61.3 里把它当 panic，导致误判成“25 次全灭”；
真实情况是**中间就落地过一次**，只是被解析 bug 吞掉了。

同时更正：`s2`、`t3`、`t5`、`m3`、`m4`、`m5`、`w3`、`owinit` 等单元的
“NORECORD”**只能算“未知”**（panic 会同时吃掉 `boot_id` 和未回写的日志），
不能记成“没落地”。

补充实现（本轮已入库）：
* `GLK_TWO_PASS=<n>`：第二遍盖章的 shift 由参数决定（原来死钉 8）。
* 第二遍（n=3）会把 `0x38` 喂给表的第 12 项（历史上是 `ww_ctx = 0`）——
  这正是 `GLK_TWO_PASS=3` 那次 `waiter->lock == NULL` panic 的来源；
  已改成在 `GLK_TWO_PASS` 存在时把锁值也放进第 12 项。

### 61.11 下一步（本轮收口）

1. **先把 panic 变成不致命**：用已修好的 leaf 零写（`pc = (target-8)|1`）把
   `panic_on_oops` 清 0。之后所有“链越界”只会杀掉进程，`boot_id` 与日志都保得住，
   落地率才可测量。这是下一步唯一的前提。
2. **量化 `GLK_SHIFT=4`**：固定 `SHIFT=4` + DRIVE 配方，冷启后连跑 N=10，
   每跑完立刻读 `boot_id`（不要等整批），统计命中率。
3. **把 L5 的双写搬上去**：`GLK_L5` 的两步（pid0 → `cred=init_cred`）改用
   `GLK_SHIFT=4` 形状；命中后按 §60.8 的顺序验证（victim 报 uid 0 → 存活 → fork 出的
   worker 报 uid 0 → handoff）。
4. 仍待验证：`GLK_TWO_PASS=3` 的补盖章是否真的落到 `0x38`（用“`+0x1f8` 是否还 fault”
   作为判据，而不是 `boot_id`）。
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
