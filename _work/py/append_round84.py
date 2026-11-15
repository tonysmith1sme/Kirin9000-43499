#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §84: child_task IS the victim; and `success=1` only means the chain did
not fault -- the store itself often does not execute."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §84 第 84 轮：**`child_task` 就是 victim**；而 `success=1` 不等于"写执行了"

### 84.1 先纠正一个大前提

`GLK_TASK_ID` 用 kread 读 `child_task + 0x810` 的前 8 字节：

```
child_task=0xffffff812de96ac0
kread: planted addr=0xffffff812de972d0 -> pool=1936681063   (0x736f6867 = "ghos")
kread: planted addr=0xffffff812de972d4 -> pool=1634036852   (0x61656c74 = "tlea")
L5 id: comm=[ghostlea] (736f6867 61656c74)
```

⇒ **perf 泄漏出来的 `child_task` 就是 victim 的 `task_struct`**，偏移也对（comm@0x810 ✓）。
之前 §79.2 / §82.1 判"不是 victim / 不是本进程"是**基于"写之后没变化"**，
而那个推断的前提（写会执行）是错的 —— 见 84.2。

### 84.2 `success=1` 只代表"链没崩"，不代表"store 执行了"

`GLK_TASK_WTEST` 的设计：`before = kread32(comm)` → 写 → `after = kread32(comm)`。
实跑第一步就暴露了问题：

```
kread: planted addr=0xffffff8319f99750 -> pool=4096      ← 写"成功"，但读数是 poolsize 的默认值
```

`0xffffff8319f99750` 就是 `child_task+0x810`，而同一地址在 i1 那次读出来是 `"ghos"` ✓。
⇒ 这笔 plant **报了 success 但没有生效**（读数仍是未重定向时的 4096）。

把 §73 以来所有证据放在一起，判读是统一的：

| 现象 | 解释 |
|---|---|
| `boot_id` 有时真的变、`poolsize` 有时真的重定向 | store **执行了** |
| `success=1` 但 `boot_id`/`comm` 不变 | store **没执行**，链只是"没崩" |
| `.data` 目标命中率高、task 目标"从不生效" | 只是概率不同，不是地址区间问题 |

也就是说：**`consumer_success`/`success` 是"链跑完了"的判据，不是"写落地"的判据**。
真正的判据只有**读回**（`boot_id` / `poolsize` / `comm`）—— 现在我们有 kread，
所以从这一轮起，所有写都可以用"写→读回"来诚实计数。

### 84.3 于是 L5 的真正剩余问题变了

不是"找 task 地址"（已经找到了：`child_task` 就是 victim），
而是 **让 `*(victim_task + 0x800) = init_cred` 这笔 store 真的执行**。

下一轮要做的实验（全部用读回判据，不再看 `success`）：

1. 对 `comm` 这个**可读回**的目标，扫一组参数（`GLK_SHIFT=0..8`、`GLK_CLEAN`、
   `GLK_ONE_CALL`、`GLK_TWO_PASS`），每组 4 次，**统计真正执行的比例**；
2. 找出最高的一组之后，再用它打 `cred`（`+0x800`）；
3. 若所有参数下 task 目标都执行不了，说明 slab 页与 `.data` 页在写原语里有本质差异，
   那时再回头看 `rb_erase` 的 `__rb_change_child` 在两种页上的行为差异。

### 84.4 本轮产物

| 文件 | 内容 |
|---|---|
| `ghostlock-app/.../cve_2026_43499_backend.cpp` | `GLK_TASK_ID`（读回 comm 认任务）、`GLK_TASK_WTEST`（写→读回自检）、`kread_plant`/`kread_fetch` 拆分、proxy 改成 plant→fork→fetch（`patch_task_id.py`、`patch_task_wtest.py`、`patch_plant_fork_fetch.py`） |
| `_work/dev/task_id.sh` / `task_wtest.sh` | 两种跑法 |
| `_work/id_i1.log` / `wt_w1.log` / `py_f1.log` | 本轮证据 |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
