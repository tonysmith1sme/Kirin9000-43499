#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append section 88 to the master log."""
import io

P = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = '''
## §88 第 88 轮：进度快照 + `GLK_CRED_RB`（slab 写落地自检）就绪待跑

### 88.1 现在的坐标

| 项 | 状态 |
|---|---|
| 写原语代数 | **定死**：value 臂 `*(u64*)T = V` 且 `*(V+8\\|V+0x10) = T`；leaf 臂 `*(u64*)T = 0` |
| 驱动通道 | **定死**：只有 `sched_setattr`（MIN chainwalk、`requeue==true`）能走到 `rt_mutex_dequeue()`；`FUTEX_LOCK_PI` 永远不 requeue |
| 运行期存活 | **已修**：SIGPIPE 曾让进程在 route 之后静默死亡（§86），现在每跑一次都打 `child uid = N` |
| 目标确认 | **已建**：`GLK_L5_VERIFY` 用两次 kread 读 `child_task->comm` 判 victim（§87） |
| 写落地 | `.data` 目标 ✅（`boot_id` / `ctl_table` 槽 / `poolsize` kread 通道）；**task 相对目标 ❌**（四组参数全 `uid 2000`） |
| L5 | 未达成。`cred → verdict → verify → pid0` 顺序就位，卡在“cred 那笔 store 不执行” |

### 88.2 本轮唯一的悬案被切成两个互斥假设

在 `child_task + 0x800` 上，cred 的 store 从未观测到效果。两种可能：

1. **store 执行了，但 `cred` 不在 `+0x800`** —— 与 `__arm64_sys_getuid`
   里 `ldr x8,[x8,#0x800]` 的反汇编冲突，需要重新核对（也许那一条读的是
   `current->cred` 之外的东西，或 `real_cred` 与 `cred` 分居两处）；
2. **store 从未执行** —— 即写原语对 slab 页不生效，而 `.data` 页生效。

`GLK_CRED_RB` 一次实验同时判掉一个：把 `init_cred` 别名写进
`child_task + 0x800`，再用两次 kread **读回同一个地址 8 字节**：

```
L5 crb: write_ok=1 want=0xffffff80037848d0 readback=0xffffff80037848d0
        => STORE EXECUTED (cred offset suspect)
L5 crb: write_ok=1 want=0xffffff80037848d0 readback=0xffffff8xxxxxxxxx
        => STORE DID NOT EXECUTE
```

读回值就是判据本身：`want` = `init_cred` 别名 `0xffffff80037848d0`；
若读到别的 `0xffffff8…` 指针，那就是 victim 原本的 cred，说明 store 没落地。

### 88.3 本轮产物（已构建，待真机）

| 文件 | 内容 |
|---|---|
| `ghostlock-app/.../cve_2026_43499_backend.cpp` | `GLK_CRED_RB`（写 + 双 kread 读回 + 一句话判读），插在 `cred_ok` 之前 |
| `_work/py/patch_cred_rb.py` | 该补丁（幂等性差：重复执行会插两份，已用 `git checkout` 回退后单次应用） |
| `_work/dev/l5_crb.sh` | 设备脚本：§86 已验证的 oracle 配方 + `GLK_CRED_RB=1`，跑完直接 grep `L5 crb:` |
| `ghostlock-app/build/native/ghostlock` | 1075840 字节，编译通过 |

### 88.4 卡在哪 / 下一步

* 本轮设备离线（`adb devices` 空），构建产物未能上机，实验只是**就绪**。
* 上机顺序：`push glkM6` → `sh l5_crb.sh` → 收集 3~5 条 `L5 crb:` 判读：
  * 全部 `STORE DID NOT EXECUTE` ⇒ 转向“写原语对 slab 页不生效”这一支：
    对比 `.data` 与 slab 页在 `rb_erase` 三条 store 上的差别（fake node 的
    `parent` 字段来源与目标页无关，更可能是目标页当时不可写 / `T` 落在
    slab 对象以外），考虑把目标换到**同页内的另一偏移**或换一棵树；
  * 出现 `STORE EXECUTED` ⇒ `cred` 偏移假设要重做：用反汇编重新定位
    `current->cred` 的读点（`getuid` 那条 `[x8,#0x800]` 需要复核基址）。
* 无论哪一支，L5 的最后一笔 `pid = 0`（`child_task + 0x640 = PAGE_OFFSET`）
  都必须等 cred 落地路径稳定后才能复用同一套判据。
'''

s = io.open(P, encoding='utf-8').read()
assert '## §88' not in s
s = s.rstrip('\n') + '\n' + TEXT
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('appended 88, size', len(s))
