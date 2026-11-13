p = r'E:\Kirin9000-43499\work\timer-98260\README.md'
s = open(p, encoding='utf-8').read()

add = r'''
## 4. 路线 ①（原地复用复现）实测结论

不依赖页回收：victim 的 `k_itimer` 经 `call_rcu` free 后槽位回到
`posix_timers_cache` 的 freelist，紧接着新建的 `CLOCK_THREAD_CPUTIME_ID` 定时器
（LIFO）大概率落在同一槽位并 arm，于是陈旧指针的 `timerqueue_del()` 擦的是
**另一个树里的活节点**；`cleanup_timerqueue()` 还会对它做
`node->pc = node` 与 `((struct cpu_timer *)node)->head = NULL`。

`--demo-reuse` 实现：触发 → `waitid(WNOWAIT)` 扣僵尸 → 等 250 ms（RCU 回落）→
同一 CPU 上建 N 个各带唯一 `sival_int` 的线程 CPU 定时器（3 ms CPU 到期）→
reap（擦除发生）→ **再往同一 tqhead 插入一个新节点**（判据）→ 数信号。

实测（8 个定时器 × 多轮）：

```
round0: post-erase insert returned rc=0 errno=0 -> insert OK, no structural damage
round0: signals total=8 missing=0 duplicated=0
设备存活，退出时内核走完该 tqhead 也没有 WARN
```

**结论：这条路上"擦除真的发生"与"擦除没发生"仍然不可区分。**
按代码路径推演，这种破坏是**良性**的：

- `ctmr->head = NULL` 只让到期路径跳过 `cpu_timer_dequeue`，而
  `posix_timer_queue_signal` 照样投递 ⇒ 信号一个不少；
- `node->pc = node`（RB_CLEAR_NODE）后节点仍是 `rb_root`，但它的
  `rb_left/rb_right` 仍是 0 ⇒ 后续 `timerqueue_add` 只是把新节点挂在它下面，
  **不会成环**，因此既不 hang 也不 BUG。

要拿到用户态可见的判据，必须让那个节点**同时是某人的孩子**（即它的 pc 指向
树内另一个节点）——只有在复用定时器不是树根时才会发生。可尝试：
让复用线程先建 **1 个** 长到期定时器再建 victim 的接替者，使被复用的节点成为
非根节点；或在擦除后立刻 `timer_settime` 同一定时器让 `timerqueue_del` 对
`RB_EMPTY_NODE` 触发 `WARN_ON_ONCE`（需 `panic_on_warn=1` 才可见）。

**这一轮没有拿到确定性证据，但把"良性破坏"这个结论坐实了**，也就说明：
用 98260 在这台机器上要拿到*可观测效果*，仍然卡在同一件事——
没有内核日志面，也没有可控的 order-1 介质。

'''

s = s.replace('## 5. 复现步骤', add + '## 5. 复现步骤')
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('ok')
