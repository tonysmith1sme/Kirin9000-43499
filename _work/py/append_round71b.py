#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §71.6: tracefs raw ring buffer is usable on this device, unlike
set_event/current_tracer -- the nova6 port's KASLR channel."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
### 71.6 顺手拿到一条更可靠的 slide 通道（nova6 用的那条）

之前记的是"tracefs 全封"（`set_event`/`current_tracer`/`events/*/enable` 全部拒绝）。
这次按参考逐个文件核对，发现**关键的两个是可用的**：

```
/sys/kernel/tracing/tracing_on                                  0666   (当前 0)
/sys/kernel/tracing/per_cpu/cpu5/trace_pipe_raw                 -r--r--r--  ← 世界可读
/sys/kernel/tracing/events/sched/sched_blocked_reason/enable    0666   ← 可写
/sys/kernel/tracing/events/sched/sched_blocked_reason/format    -r--r--r--
/sys/kernel/tracing/events/sched/sched_blocked_reason/trigger   0666
```

（而 `set_event` / `current_tracer` 仍是 `-?????????` = SELinux 拒绝 stat。）

nova6 移植里那段就是这么解 KASLR 的：

```c
/* Tracefs KASLR: uid 2000 can enable sched_blocked_reason and read
 * per-cpu trace_pipe_raw.  Huawei format adds funname/offset/size;
 * event id 60 from this guest.  worker_thread bl schedule return is
 * worker_thread+0x590 = KIMAGE+_text+0x102e40. */
#define SLIDE_TRACEFS_EVENT_ID 60
#define SLIDE_TRACEFS_WORKER_OFF 0x590ULL
#define SLIDE_TRACEFS_WORKER_SIZE 0x960ULL
```

即：打开 `sched_blocked_reason`、让一个 known 的阻塞点发生（他们用
`worker_thread` 的 `schedule` 返回）、读 `trace_pipe_raw` 的原始 entry，
里面的 **caller 就是 `.text` 指针** ⇒ slide。

本机实测 `trace_pipe_raw` 现在读 0 字节（`tracing_on=0`、事件未使能），
但**文件权限都允许**，所以这条链在本机是可搭的，比我们的 perf 投票更硬
（perf 解出来有时有 2 个候选，见 §70 之前那次 `0x16b7670000 / 0x16b7880000`）。

⇒ 采纳为后续的 slide 通道（`_work/dev/slide_tracefs.c` 待写）：
它不依赖任何写原语，也不受 HKIP 影响。
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
