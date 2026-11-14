p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
---

## 20. 第 26 轮：确定性握手 + 找到真正的结构性障碍

### 20.1 已达成：命中率从概率 → 确定

`GLK_RELEASE_PIPE`（pipe 握手，见 §19）：消费者跑完链再写 pipe 释放 pselect ⇒
**毒值对照 3/3 全部命中**（此前 1/3~1/5）。这条改动是可信的、已提交。

### 20.2 顺着确定性把失败点一路推到了结构性问题

每修一处，失败点就往前挪一步（这是"确定性"带来的好处，以前是随机）：

| 顺序 | oops 现场 | 原因 | 处理 |
|---|---|---|---|
| 1 | `try_to_wake_up+0x68`（`[9]` wake） | `waiter->task` = payload 页 / 或 `lock_owner=0` | 加 `GLK_TASK_OWNER`、假顶层 waiter（`GLK_FAKE_TOP`） |
| 2 | `adjust_prio_chain+0x1f8`（`trylock(NULL)`） | 消费者 `futex_lock_pi` 兜底产生**第二条链** | `GLK_NO_FALLBACK` |
| 3 | `adjust_prio_chain+0x5b8`（入队走查垃圾指针） | **`R` 放在 `0xE80`，而 `0xE88` 非零**（= `base+0x300`）⇒ 走查走进假 waiter | `R` 挪到 `0xF00`（dump 显示 `f00/f10` 全零） |
| 4 | `adjust_prio_chain+0x14dc` + `lr=rt_mutex_adjust_pi` | **`BUG_ON(w->lock != lock)`**（`rtmutex_common.h:64`） | ← 结构性障碍，见 20.3 |

### 20.3 结构性障碍：伪造节点仍挂在**真实 lock 的 waiter 树**里

我们伪造的节点本来就来自真实 futex 的树（这正是漏洞），
`rt_mutex_dequeue()` 后 `RB_CLEAR_NODE()` 只清 `tree_entry`，**并没有把它从真实树里摘掉**。
于是同一个 `sched_setattr` 里随后的 **deboost**（`rt_mutex_setprio → rt_mutex_adjust_pi`）
再查 `rt_mutex_top_waiter(real_lock)` 时，发现该节点 `->lock` 指向我们给的窗口
（页/零页）≠ 真实 lock ⇒ `BUG_ON` ⇒ panic。

这不是"形状"能修好的，必须满足其一：

1. **把真实 lock 的 `rb_leftmost` 清空/指向自洽节点**（需要真实 lock 地址——
   oops 里能看到，如 `x8/x22=ffffff810ad58300`，但每次开机不同）；
2. **让 deboost 不发生在我们的线程上**：deboost 作用于"优先级被改变的那个 task"
   = 我们的线程，天然会遇到 ✗；
3. **在 pselect 返回后立刻退出进程**：deboost 在返回用户态之前执行 ✗ 做不到；
4. **换攻击面**：让链从 `task_blocks_on_rt_mutex`（chwalk=0，没有 deboost）进入，
   而不是从 `rt_mutex_setprio` 进入 —— 这也是参照流程用 `GLK_DRIVE`
   （`futex_lock_pi` 侧驱动）而非 `sched_setattr` 的原因。

⇒ **第 4 条是最有希望的**：代码里已有 `GLK_DRIVE`（用 `futex_lock_pi` 驱动链），
它走的就是 `task_blocks_on_rt_mutex` 入口，不会在末尾触发 deboost。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '## 20. 第 26 轮' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted §20')
else:
    print('already')
