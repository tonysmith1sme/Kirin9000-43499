p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 17.15 第 20 轮：时序假设被证伪，真正的问题是**盖章可靠性**

试了两个方向：

| 方案 | 做法 | 结果 | 结论 |
|---|---|---|---|
| `GLK_ORDERED` | 消费者等 `consumer_fire`（盖章后才放行） | DIED | **方向错误**：链必须在 pselect **阻塞期间**跑——盖章只存在于那时的栈帧里，pselect 返回后帧就没了 |
| `GLK_ONE_CALL` | 消费者每轮只打一发，试图落进 pselect 窗口 | DIED | 仍然时常落在窗口外 |

最新 oops（one-call + arm）：

```
pc : try_to_wake_up+0x68      lr : rt_mutex_adjust_prio_chain+0x12fc
x25: ffffff880d6adb80        ← **真实 pi_mutex**，不是我们页里的锁
```

⇒ 假顶层 waiter（`GLK_FAKE_TOP`）只在链用的是**我们的锁**时才有效；
这一次链用的是真实锁 ⇒ `prerequeue != top` ⇒ 走了 wake ⇒ 崩。

**统一结论**：`select_stack` 路线的**盖章命中率**是瓶颈 ——
命中时一切正确（擦除 + store + 干净退出都实测过），
未命中时链作用在真实对象上并以 panic 收场。按本轮多次运行观察，命中率大致
**1/3 ~ 1/5**，且失败代价是重启（反复 panic 还会让设备退化）。

**因此确定性修法只有一条**：改用**连续拷贝**的盖章系统 ——
参照流程的 `rt_sigreturn`/fpsimd（`fpsimd_context` 0x220 B 连续写到内核栈缓冲），
它把内容一次性铺到栈上，不需要"猜 shift + 抢窗口"。这是一条新的 syscall 路线，
工作量约等于本轮全部 pselect 调试的总和。

**备选（便宜但脏）**：把 pselect 运行放进循环，靠命中率命中一次即可
（失败要付一次重启，约 60 s，且设备会退化），适合只做一次验证。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 17.15' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 17.15')
else:
    print('already')
