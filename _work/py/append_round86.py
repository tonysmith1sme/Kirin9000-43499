#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §86: SIGPIPE was killing the exploit silently; with it ignored the L5
verdict is finally visible every run."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §86 第 86 轮：**静默死亡的元凶是 SIGPIPE** —— L5 现在每跑一次都有明确判读

### 86.1 定位过程

先用"oracle（`.data` 目标）"做对照，同一份二进制、同一套 env，只换目标：

```
[*] L5: route verdict cred=1 (informational)
[*] child uid = 2000
[-] L5: victim did not report uid 0; retiring victim
```

**oracle 的日志是完整的**，而 task 目标的运行永远停在 `PI route done` 之后一行都没有。
两者唯一的差别是**目标地址**，再加上"没有 kernel panic、没有 tombstone（logcat 里
`Fatal signal` 那条是 init 在开机时崩的，与我们无关）" ⇒ 只能是**信号**。

最符合的信号是 **SIGPIPE**：victim 的 `cred` 一旦被改成 `init_cred`（kernel SID），
它那条命令管道就可能 EPIPE，而我们的主进程**没忽略 SIGPIPE** ⇒ 默认动作 = 静默终止。

### 86.2 修法与效果

`main()` 里加：

```c
(void) signal(SIGPIPE, SIG_IGN);
```

修完立刻见效，同样的 task 目标运行第一次给出了完整判读：

```
child_pid=24272 child_task=0xffffff82c2064c40
L5 L5: cred=init_cred attempt 1/1 target=0xffffff82c2065440 value=0xffffff80037848d0
=== L5: cred=init_cred === target=0xffffff82c2065440 mode=2 leaf=0
L5: route verdict cred=1 (informational)
child uid = 2000
[-] L5: victim did not report uid 0; retiring victim
```

⇒ **链没崩、也写了，但 cred 那笔 store 没有执行**（uid 仍 2000）。
这是第一次拿到"干净、可重复"的否证，而不是"日志消失"。

### 86.3 另一种失败模式（要区分开）

同一批里的 `w1/w2/w3` 三次都死在更早的位置：

```
[*] prepare_kernel_page ok attempt=1 +1235ms
[*] [T+1583ms]   heap spray done        ← 之后设备 panic 重启
```

即**链在 route 早期就崩了**（与 store 无关）。所以以后每个样本都要区分三态：

| 日志结尾 | 含义 |
|---|---|
| `child uid = 0` + `VICTIM IS uid 0` | ✅ L5 |
| `child uid = 2000` | 链跑完、store 没执行 |
| 停在 `heap spray done` / `PI route done` 之后设备重启 | 链崩了（panic），样本作废 |

### 86.4 下一轮（有明确判据了，直接扫参数）

固定"三态判读"，扫：
`GLK_ONE_CALL=0`、`GLK_CLEAN=0`、`GLK_SHIFT ∈ {0,2,6}`、`GLK_TWO_PASS=<n>`，
每组 4 个样本，统计第二态与第一态的比例；一旦出现 `child uid = 0`，
立刻接着做 pid0（`+0x640`）并按 §60 的顺序验证存活。

### 86.5 本轮产物

| 文件 | 内容 |
|---|---|
| `ghostlock-app/src/core/main.cpp` | `setvbuf(_IOLBF)` + **`signal(SIGPIPE, SIG_IGN)`** |
| `ghostlock-app/.../cve_2026_43499_backend.cpp` | `l5_write` 里 `attack_write` 之后的**无缓冲探针** |
| `_work/dev/l5_var.sh` / `l5_oracle_probe.sh` | 可带参数覆盖的跑法 / oracle 对照 |
| `_work/lb_q1.log`、`lb_p1.log`、`lv_w1.log` | 本轮证据 |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
