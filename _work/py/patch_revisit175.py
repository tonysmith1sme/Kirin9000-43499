p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 17.5 第 15 轮：**写原语第一次做到"稳定 + 可重复"**

关键修法两条（都由 oops 直接指出）：

1. **`GLK_ONE_SHOT`**：`attempts` 从 4 降为 1。
   每次 attempt 都会把我们的伪造节点留在**真实 lock 的 waiter 树**里，
   下一次 attempt 必然撞 `rt_mutex_top_waiter()` 的 `BUG_ON`
   （`rtmutex_common.h:64`）或在 `rt_mutex_enqueue()` 的走查里踩空。
2. **页尾窗口**：`lock = payload_base + 0xE00`、`R = payload_base + 0xE80`、
   `parent = payload_base + 0xF00`（三者互不重叠；最初把 parent 设成 0xE00 与 lock
   重叠，`P->rb_right = T` 直接写进了 `lock->waiters.rb_root` ⇒ enqueue 从 T 走查 ⇒ 挂）。

**结果（同一配置、连续可重复）**：

| 配置 | 结果 | 含义 |
|---|---|---|
| `GLK_CLEAN + OWNER_ZERO/INIT + TASK_INIT + ONE_SHOT + SAFE_R` | **SURVIVED** | 链跑完、干净退出 |
| 同上但 `GLK_CLEAN_POISON`（R = 0xdead…） | **DIED** | **同一发写入确实执行** ✓✓ |

⇒ **写原语（`*(u64*)T = R`，T 受三零点约束）现在稳定成立、可重复**。

### 17.6 剩下的唯一一步：`[9]` 的 wake 目标

任意目标臂（`!child`）现在能跑通擦除，但死在 `[9]`：

```
pc : try_to_wake_up+0x68        lr : rt_mutex_adjust_prio_chain+0x12fc
x19: ffffff80036f4980（= init_task，我们的 task 字）
x21: 0                          ← 被 wake 的 top waiter->task 是 0
x25/x20: ffffff8810178000/+0x10 ← **真实的** pi_mutex 及其 waiters 根
fault: NULL+8
```

⇒ 链在 `[9]` 取 `rt_mutex_top_waiter(lock)->task` 并 `wake_up_process()`，
而那个顶层 waiter 的 `task` 是 0 ⇒ 空指针。

**下一步（精确）**：让 `[9]` 不进入 wake 分支，或让顶层 waiter 是"我们自己那一个"：

1. 把 `lock` 盖成页内窗口（`waiter->lock` = page+0xE00）并在 **+0xE18 写 owner**
   （本轮已加：`GLK_OWNER_INIT` 现在同时写 `LOCK_OFF+0x18` 和 `0xE18`），
   使 `[9]` 走"非零 owner"分支 ⇒ 不经 wake，直接进 `[10]`–`[12]`；
2. 若仍进 wake，则把 `waiter->task` 换成**当前真实 owner 的 task**
   （链里 `x25` 指向的 pi_mutex 的 owner 可从 oops 读到）；
3. 备选：先把真实 lock 的 `waiters.rb_leftmost` 变空（我们写 8 字节的能力可以做到
   写 0，但需要知道该地址 —— oops 已能给出）。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 17.5 第 15 轮' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 17.5/17.6')
else:
    print('already')
