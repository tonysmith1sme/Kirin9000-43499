#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §61.7-§61.9: the driver mistake (GLK_DRIVE -> FUTEX_LOCK_PI -> FULL
chainwalk -> no dequeue) and the evidence that the sched_setattr driver is the
only path that can reach rt_mutex_dequeue()."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
### 61.7 关键更正：`GLK_DRIVE` 选错了驱动器

`rtmutex.c` 里决定“链会不会真的 dequeue”的是 `chwalk`：

```c
static bool rt_mutex_cond_detect_deadlock(struct rt_mutex_waiter *waiter,
					  enum rtmutex_chainwalk chwalk)
{
	return chwalk == RT_MUTEX_FULL_CHAINWALK;     /* 简化写法 */
}
...
	bool detect_deadlock;
	bool requeue = true;
	detect_deadlock = rt_mutex_cond_detect_deadlock(orig_waiter, chwalk);
	...
	/* rtmutex.c:624-629 —— 只做死锁检测时“不做任何 requeue 操作” */
	if (!requeue) { ... }
	...
	prerequeue_top_waiter = rt_mutex_top_waiter(lock);
	rt_mutex_dequeue(lock, waiter);              /* ← rtmutex.c:680，唯一产生我们那笔写的地方 */
```

调用方的 `chwalk`：

| 调用者 | chwalk | 会不会 dequeue |
|---|---|---|
| `rt_mutex_adjust_pi()`（rtmutex.c:1175，来自 `__sched_setscheduler`） | **`RT_MUTEX_MIN_CHAINWALK`** | **会**（requeue = true） |
| `ftrace`/`rt_mutex_setprio` 路径（rtmutex.c:1145） | `RT_MUTEX_MIN_CHAINWALK` | 会 |
| `__rt_mutex_start_proxy_lock()`（`CMP_REQUEUE_PI`） | `HW_FUTEX_PI && enabled ? MIN : FULL`（rtmutex.c:1794-1802） | 取决于硬件 PI |
| `rt_mutex_timed_futex_lock`/`rt_mutex_slowlock`（`FUTEX_LOCK_PI`） | 见 rtmutex.c:1451/1598 之外的分支 | 我们的 oops 证明它是 **FULL**（走进 `!requeue` 分支） |

⇒ **`GLK_DRIVE=1` 把 consumer 从 `sched_setattr` 换成了 `FUTEX_LOCK_PI`，而那正是
“只做死锁检测、永不 dequeue”的那条路**。这解释了 §61.2 的 25 次全灭：
DRIVE 形状下链根本不会调用 `rt_mutex_dequeue()`，只有在 `waiter->lock` 上撞残值而死。

反证来自一次**没有 `GLK_DRIVE`** 的运行（`glkL7`，`GLK_ORDERED` + `GLK_TWO_PASS=3`）：

```
Unable to handle kernel NULL pointer dereference at virtual address 0000000000000000
Call trace:
 rt_mutex_adjust_prio_chain+0x1f8/0x16a4
 rt_mutex_adjust_pi+0x1e8/0x320          ← 正是 MIN chainwalk 那条路
 __sched_setscheduler+0xd04/0x1b30
 __arm64_sys_sched_setattr+0x3c4/0x514
```

两点进展：
1. 栈从 `futex_lock_pi` 变成了 `__sched_setscheduler → rt_mutex_adjust_pi`，
   即**走进了能 dequeue 的那条链**；
2. 故障从“用户态残留指针”变成了 **NULL 解引用**，说明 `waiter->lock` 这一格
   已经被 `GLK_TWO_PASS=3` 的第二遍盖章补上了（链越过 0x38，走到 `rt_mutex_owner(lock)==NULL`
   的 `get_task_struct(NULL)`）。

而且在这一批（CRLF 污染、没有 `GLK_DRIVE` 的两次运行）之后，`boot_id` 变成了
`2b000000-80ff-ffff-…` —— **首 8 字节是 `0xffffff800000002b`，即一个内核线性地址**，
只有我们的写原语能写出这种值，并且那次运行**没有 panic**。
⇒ **去掉 `GLK_DRIVE` + `GLK_ORDERED` + `GLK_TWO_PASS=3` 这一形状已经有过一次“落地且存活”。**

### 61.8 运维教训：panic 会同时吃掉 oracle 和日志

`boot_id` 在 RAM 里、`/data/local/tmp/*.log` 在 F2FS 的写回缓存里 —— 一旦 panic 重启，
**两者都没了**（本轮 `mx_nodrive.log` 就是这样消失的）。所以：
* 任何 panic 的运行对“是否落地”是**无信息**的，不能记成“没落地”；
* 要让实验可判读，必须先让 fault 不致命：把 `panic_on_oops` 用（已修好的）leaf 零写清 0，
  或改用能跨重启存活的 oracle。

### 61.9 下一步（修正后的优先级）

1. **换驱动器**：`GLK_DRIVE` 去掉，用 `sched_setattr`（`rt_mutex_adjust_pi`，MIN）
   作为写驱动；配 `GLK_ORDERED=1 GLK_TWO_PASS=3`。
2. **先让 fault 不致命**：跑一次 `GLK_CLEAR_PANIC` 形状的 leaf 零写把 `panic_on_oops` 清 0
   （`payload_write_layout` 的 `|1` 修复之后这一步才是安全的），之后所有“链越界”只会
   杀掉进程，`boot_id` 与日志都能保住 —— 这是把落地率变成可测量量的前提。
3. 落地稳定后回到 `GLK_L5`（§60）：pid0 → `cred = init_cred` → victim 报 uid 0 → fork 出
   worker 报 uid 0 → handoff。
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
