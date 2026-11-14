#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §72: the nova6 5.10 path -- sched_setattr as the write driver plus the
SIGUSR1 wake/kick that our port is missing."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §72 第 72 轮：参考实现里我们缺的两样东西 —— **sched_setattr 驱动 + SIGUSR1 唤醒/踢出**

读完 `Eknight-Eutopia/GhostLock-Huawei-HWWLZ` 的 `src/main.c`（同内核 5.10.43），
他们的 43499 路线和我们**不是同一条驱动**，而且多两个 `tkill`。

### 72.1 他们的完整时序（`PSELECT_WAITER_LAYOUT_5_10`）

```c
/* waiter 线程 */
futex_op(&f_pi_chain, FUTEX_LOCK_PI, ...);                 /* 自己持有 chain 锁 */
... 等 owner_started ...
futex_op(&f_wait, FUTEX_WAIT_REQUEUE_PI, 0, &timeout, &f_pi_target, 0);   /* 停在 f_wait 上 */
do_pselect_fake_lock_route();                              /* 盖章 + pselect */
futex_op(&f_pi_chain, FUTEX_UNLOCK_PI, ...);

/* owner 线程 */
futex_op(&f_pi_target, FUTEX_LOCK_PI, ...);                /* 拿 target */
futex_op(&f_pi_chain,  FUTEX_LOCK_PI, ...);                /* 再拿 chain ⇒ 链路 owner→chain */

/* main 线程 */
long requeue_ret = futex_op(&f_wait, FUTEX_CMP_REQUEUE_PI, 1, (void *)1, &f_pi_target, 0);
#ifdef PSELECT_WAITER_LAYOUT_5_10
	/* EDEADLK is the GhostLock trigger: remove_waiter drops the tree node
	 * but leaves waiter_task->pi_blocked_on.  The waiter stays on f_wait;
	 * wake it before the 8s timeout path can clean the leftover. */
	futex_op(&f_wait, FUTEX_WAKE, 1, NULL, NULL, 0);
	syscall(SYS_tkill, waiter_tid_now, SIGUSR1);       /* ← 关键 1：把 waiter 从 futex 唤醒 */
#endif

/* consumer 线程（每一发） */
long sched_ret = sched_setattr_tid(tid, consumer_nice);   /* ← 关键 2：驱动用的是 sched_setattr */
if (sched_ret == 0) {
#ifdef PSELECT_WAITER_LAYOUT_5_10
	syscall(SYS_tkill, tid, SIGUSR1);                  /* ← 关键 3：把 waiter 从 pselect 踢出来 */
#endif
}
```

### 72.2 对照我们的实现，缺的正是这三处

| 参考 | 我们（`ghostlock-app`） |
|---|---|
| 驱动 = `sched_setattr_tid(waiter_tid, nice-1)` ⇒ `rt_mutex_adjust_pi`（**MIN chainwalk，会 dequeue**） | 配方里写死 `GLK_DRIVE=1` ⇒ consumer 走 `FUTEX_LOCK_PI`（**FULL chainwalk，只做死锁检测、不 dequeue**，§61.7 已从源码确认） |
| EDEADLK 后 `FUTEX_WAKE(f_wait)` + `tkill(waiter, SIGUSR1)` 把 waiter 从 futex 唤醒，避免 8 s 超时路径把残留清掉 | **没有**（全仓 grep 无 `tkill`/`SIGUSR1`） |
| 每发 `sched_setattr` 成功后 `tkill(waiter, SIGUSR1)` 把 waiter 踢出 pselect | **没有** |
| waiter 线程装 SIGUSR1 handler | **没有** |

### 72.3 为什么这三个缺一不可（机制解释）

1. **驱动必须是 `rt_mutex_adjust_pi`**：`sched_setattr` → `__sched_setscheduler` →
   `rt_mutex_adjust_pi(task)` → `rt_mutex_adjust_prio_chain(task, RT_MUTEX_MIN_CHAINWALK, …)`，
   而 `rtmutex.c` 里只有 `requeue == true` 才会走到
   `rt_mutex_dequeue(lock, waiter)`（第 680 行）——那才是我们那笔写。
   `FUTEX_LOCK_PI` 的 FULL chainwalk 在 624-629 行明确"不做任何 requeue"。
   ⇒ **我们之前 30+ 次全灭，一半原因在这里**（§61b 已发现，但配方没改）。
2. **EDEADLK 后必须把 waiter 从 futex 上弄下来**：残留的 `pi_blocked_on` 只有在 waiter
   还"挂着"时才有效，而 `FUTEX_WAIT_REQUEUE_PI` 的超时路径会把它清掉；
   参考用 `FUTEX_WAKE + SIGUSR1` 抢在超时之前把它唤醒。
3. **SIGUSR1 的第二次踢出（pselect 期间）**：信号进入内核会先压一个 sigframe，
   `pselect` 的 `core_sys_select()` 从**不同的栈深**开始，`stack_fds[]`（三组
   `fd_set` 的栈缓冲）落点随之平移 —— 这正是 `PSELECT_WAITER_LAYOUT_5_10`
   这个编译开关存在的理由：**5.10 要用"信号介入后"的栈布局才压得到那个已释放的
   waiter 帧**。而 §61 里我们量的正是"三组 fd_set 只有第一组压得中"，
   对应 `0x38`（`waiter->lock`）永远压不到 ⇒ 链在 `+0x1f8` 上 `raw_spin_trylock(0)` 崩。
   ⇒ **另外一半原因在这里。**

### 72.4 下一轮的具体改动（已定，按序做）

1. **配方层**：`GLK_DRIVE` 从 L5/写原语配方里去掉（用 `sched_setattr` 驱动）。
2. **代码层（`race/threads.cpp`）**：
   * waiter 线程装 `SIGUSR1` handler（空函数）并 `pthread_sigmask(SIG_UNBLOCK)`；
   * `PiRace::run()` 在 `CMP_REQUEUE_PI` 返回 EDEADLK 后加
     `FUTEX_WAKE(wait_futex, 1)` + `tkill(waiter_tid, SIGUSR1)`；
   * consumer 在 `sched_setattr` 成功后 `tkill(waiter_tid, SIGUSR1)`。
3. **几何层**：先按参考的默认 shift（-2）试，再回 `SHIFT=4`；
   判据仍是 `boot_id` 内容变化 + 是否 panic。
4. 若这三处补齐后 `+0x1f8` 不再 fault，链就能走到 `rt_mutex_dequeue()`，
   那时 §60 的 L5 两笔写（pid0 → cred）才真正有机会落地。

### 72.5 本轮产物

这一轮主要是**读源码定位差异**，没有产生可提交的代码；相关结论已并入
`README.md` §8 的 P1 条目与本节。
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
