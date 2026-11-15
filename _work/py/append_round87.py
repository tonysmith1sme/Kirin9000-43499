#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §87: the parameter sweep and the target-verification block."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §87 第 87 轮：参数扫描四组全 2000；加了"写前验证目标"

### 87.1 参数扫描（都用 §86 的三态判读）

| 配置 | 干净样本 | 结果 |
|---|---|---|
| base（`SHIFT=4 CLEAN=1 ONE_CALL=1`） | ✅ | `child uid = 2000` |
| `ONE_CALL=0` | ❌ ×3 | 三次都 panic，无干净样本 |
| `CLEAN=0` | ✅ | `child uid = 2000` |
| `SHIFT=2` | ✅ | `child uid = 2000` |
| `SHIFT=0` | ✅ | `child uid = 2000` |

⇒ 四组干净样本**全部 2000**：在 `child_task + 0x800` 这个目标上，
cred 那笔 store 目前**一次都没执行**，而 `.data` 目标（`boot_id`、`ctl_table` 槽）
却能稳定看到效果。这个不对称现在是中心问题。

### 87.2 新增 `GLK_L5_VERIFY`：写之前先确认目标

两次 kread 读 `child_task->comm`，打印 `victim=0/1`：

```
[*] L5 verify: comm=ffffffff 61656c74 victim=0
[-] L5 verify: child_task is not the victim; skipping the cred write
```

这一次运行里第一半读**失败**（`0xffffffff` = 落地校验为假），第二半读到 `"tlea"`
⇒ comm[4..8] 确实是 victim 的 ✓。两点收获：

1. 连 `.data` 目标的 plant 也会**偶发失败**（返回 `0xffffffff`），
   §86 的"落地校验"确实在起作用；
2. 需要**两半都成功**才能确认目标，所以验证块要能重试（下一轮补）。

### 87.3 下一轮的判定实验（直击不对称的根源）

**读回式自检**：把 `init_cred 别名` 写到 `child_task + 0x800`，然后用 kread
**读回同一个地址 8 字节**（两次 kread）：

* 读回 = `0xffffff80037848d0` ⇒ **store 执行了**，那 uid 不变就说明 `cred` 不在 0x800
  （与 `__arm64_sys_getuid` 的反汇编冲突，需要重新核对）；
* 读回 = 原来的 cred 指针（形如 `0xffffff8…`，不是 init_cred）⇒ **store 没执行**，
  那问题就纯粹在"写原语对 slab 页不生效"，接下来要对比 `.data` 与 slab 页在
  `rb_erase` 三条 store 上的差异（`__rb_change_child` 读的是 `parent->rb_left/right`，
  `parent` 来自我们 fake node 的字段，与目标页无关——所以更可能是**目标页本身**的问题，
  例如该页当时不在页表里，或 `T` 落到了 slab 的 freelist 之外的 padding）。

### 87.4 本轮产物

| 文件 | 内容 |
|---|---|
| `ghostlock-app/.../cve_2026_43499_backend.cpp` | `GLK_L5_VERIFY`（写前读 comm 确认目标） |
| `_work/dev/sweep27.ps1` | 参数扫描脚本（configs × 3 tries，输出干净样本） |
| `_work/dev/l5_ver.sh` | verify 版跑法 |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
