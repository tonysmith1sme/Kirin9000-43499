#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append section 94 (shift sweep + silent post-route death) to the master log."""
import io

P = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = '''
## §94 第 94 轮：`GLK_SHIFT` 扫描与“route 之后静默死亡”复现

### 94.1 `U → cred → S` 扫描（`sweep_gid.ps1`，6 轮）

| 结果 | 次数 | 判据 |
|---|---|---|
| 链自身 fault | 3 | `rt_mutex_adjust_prio_chain+0x1f8` NULL deref（进程 `glkMG`，不是 victim） |
| 干净 miss | 3 | `L5 unshare: …` + `L5 gid commit: … errno_uid=22 errno_gid=22`（EINVAL = 仍在 userns 且交换没落地）+ `child uid = 65534` |
| 落地 | 0 | — |

⇒ 交换落地率仍是瓶颈；`S` 的 EINVAL 每次都是“交换没落地”的旁证（victim 仍是 userns cred）。

### 94.2 `GLK_SHIFT` 扫描（`sweep_shift94.ps1`）

| SHIFT | 结果 |
|---|---|
| 4 | 1 fault + 1 miss(no uid) |
| 2 | 2 × miss(no uid)，**无 fault** |
| 0 | 2 × miss(no uid)，**无 fault** |

`miss(no uid)` = 日志停在 `[route] threads joined` / `PI route done`，**之后一行都没有**，
设备不重启、无 oops ⇒ 与 §92.4 的“静默消失”同一现象。

### 94.3 静默死亡的候选原因（下一轮要判定）

1. **stdout 仍被 route 重定向**：`select_stack` 会把选定 fd `dup2` 到 0..n，
   `restore_standard_io()` 若失败，后续 `pr_*` 全部写进无人读的管道 ⇒ 表现为“没有日志但进程还活着”。
2. **交换打到了 exploit 自己的 task**（`child_task` 判错）⇒ HKIP `force_sig(SIGKILL)`，
   只有杀没有崩。
3. victim 被 `force_sig` 杀掉后，exploit 在 `verify_w2_stage` 的 `read()` 上撞 EOF 但日志被 1 吞掉。

判别办法（下一轮第一条）：`ls -l /proc/<exploit_pid>/fd/1` 与 `readlink`，
或者在 route 之后立刻 `write(2, "probe\\n", 6)`（stderr 不经 route 的 fd_set），
看是否只有 stderr 能出来。`l5_write` 里已经有 `[probe] attack_write returned` 的 stderr 探针，
本轮日志里它出现了（说明 stderr 通畅、stdout 可疑）。

### 94.4 本轮代码

| 开关 | 说明 |
|---|---|
| `GLK_PID0_VALUE` | pid 写的值；低 32 位=pid（0 走默认 true，1 读 pid 1 的位），奇偶兼作 rb 颜色 |
| `GLK_GID_COMMIT` | 交换后让 victim 发 `S`，用合法 commit（`hkip_update_xid_root`）点亮 gid 位 |

§93.1 已用 `GLK_PID0_VALUE=ffffff8000000001` 反证：即便 pid 写成 1，
HKIP 仍然抓 uid root ⇒ 它读的是 `thread_pid`，我们写 `task->pid` 无效。
'''

s = io.open(P, encoding='utf-8').read()
assert '## §94' not in s
io.open(P, 'w', encoding='utf-8', newline='\n').write(s.rstrip('\n') + '\n' + TEXT)
print('appended 94')
