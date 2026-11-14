#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §63 (round 63): cred-first order, GLK_L5_ORACLE=comm, and the
accidental but very useful discovery that a landed store in boot_id's ctl_table
shows up as a *mode change* on /proc/sys/kernel/random/boot_id."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §63 第 63 轮：`boot_id` 的 `mode` 被改写 —— 一个新的落地探针

### 63.1 结论速览

1. **`ORDERED` 在所有 shift 下都 panic**（-2/-1/0 实测：`+0x1f8`，NULL 或用户态残留指针）；
   能落地的几何是 **`SHIFT=4` 且不带 `ORDERED`**。
2. L5 的两笔 task 相对写（`&task->cred`、`&task->pid`）跑了 16 次尝试全部未落地，而
   同一形状打 `.data`（boot_id 的 ctl_table）却**第一次就落地** ⇒ 差别不在几何，而在
   **目标地址**：`child_task` 来自 `perf_find_task()` 的投票（76/256），很可能根本不是 victim。
3. 落地判据意外地变便宜了：m1 那次跑完，`ls -l /proc/sys/kernel/random/boot_id` 从
   `-r--r--r--` 变成 **`-rwS--S-wT`**，于是 `cat` 直接 `Permission denied`
   ⇒ **一条 store 打进了 ctl_table 条目，把 `mode` 改了**。这比"读回内容"更廉价，
   而且不依赖 `proc_do_uuid` 的 `data` 是否有效。
4. 因为 `mode` 被改坏，本轮 kread 的读回通道被自己关掉了（EACCES）；重启即恢复。

### 63.2 实现（本轮入库）

| 变化 | 说明 |
|---|---|
| `l5_attempts = 8` | 每笔写 8 次 route 尝试（原来 4） |
| **cred 先、pid0 后** | victim 的 uid 是通过 `read()`/`getuid()`/`write()` 报的，这三者都不经过 `hkip_check_*()`，所以**只要 cred 落地就会报 uid 0**；而 pid0 是否落地由"victim 还能不能 fork"回答（`copy_process()` 会对 current 调 `hkip_check_xid_root()`，uid 0 而 pid 位还是 0 时必 SIGKILL） |
| `GLK_L5_ORACLE=comm` | 把 `ctl_table.data` 指向 `child_task + task_comm_off()`，期望读回 ASCII `ghostleaf_012345` ⇒ 一次同时验证"16 字节读"和"perf task 泄漏是否指向 victim" |

victim 的 `PR_SET_NAME` 是 `ghostleaf_0123456789`，comm 的 8 号字节是 `f`(0x66)，
所以 `proc_do_uuid()` 里的 `if (!uuid[8]) generate_random_uuid(uuid)` 不会触发，
不会反过来写坏 comm。

### 63.3 实测记录

| run | 形状 | 结果 |
|---|---|---|
| b1 | pid0 先，SHIFT=4 | 第一次写就 panic，日志停在 `child_pid=…` |
| c2 | cred 先，SHIFT=4，8×2 次 | **完整跑完、不 panic**，`child uid = 2000` ⇒ 两笔都没落地 |
| m1 | `GLK_L5_ORACLE=comm` | **落地**：`boot_id` 的 mode 变 `-rwS--S-wT`，`cat` 变 EACCES |
| shift 扫描 | `ORDERED` + shift=-2/-1/0 | 全部 panic（`+0x1f8`，fault=用户态/NULL） |

### 63.4 下一步

1. **换一个不碰 `mode` 的读通道**：`random_table[]` 里 `boot_id` 后面紧跟 `uuid`
   （`proc_do_uuid` 同款、`mode=0444`）。若 `sizeof(struct ctl_table)=0x40`，则
   `uuid` 的 `.data` 在 `bootid_entry + 0x48`；把 store 打那里，读
   `/proc/sys/kernel/random/uuid`，`boot_id` 的条目保持完好。
   为此需要一个 **T 偏移旋钮**（`GLK_L5_ORACLE_T=<hex 或 +0xNN>`）。
2. **用 `mode` 当落地探针**先把"哪些目标能落地"测清楚：
   同一形状下分别打 `entry+8`（本条目）、`entry+0x48`（uuid 的 data）、
   `&task->cred`、`&task->pid`，每次跑完 `ls -l` 看 mode 变没变、
   `cat boot_id` 变没变 —— 这样不用猜。
3. 一旦确认 task 相对目标"根本不落地"，就说明 `child_task` 是错的：
   改用 **kread 走 `init_task.tasks` 链表**按 pid 找到 victim 的真 `task_struct`。
4. 最后回到 §60 的 L5 链（cred → pid0 → fork 验证）。

### 63.5 本轮产物

| 文件 | 内容 |
|---|---|
| `ghostlock-app/.../cve_2026_43499_backend.cpp` | 8 次尝试、cred 先 pid0 后、`GLK_L5_ORACLE=comm` |
| `_work/py/patch_l5_order.py` / `patch_oracle_comm.py` | 两个改动的补丁脚本 |
| `_work/dev/l5_run.sh` / `kread_comm.sh` | cred-first 跑法 / comm 读法 |
| `_work/kc_b1.log` / `_work/ke_m1.log` | 两次关键运行日志 |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
