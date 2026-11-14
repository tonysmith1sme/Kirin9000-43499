p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 16.6 有了日志之后的第一次收敛（本轮实测）

按 §16.5 的闭环在本轮跑了一串对照，得到三条硬事实：

| 实验 | 配置 | 结果 | 含义 |
|---|---|---|---|
| A | `GLK_CLEAN + OWNER_ZERO + POISON_LOCK` | **DIED** | 盖章落地，链确实走到 `[4]` 并 `trylock(waiter->lock)` |
| B | `GLK_CLEAN + OWNER_ZERO + CLEAN_POISON`（lock = 页） | 存活 | 擦除**没有**执行（否则 `!tmp` 臂会写向毒值 R 而 fault） |
| C | `GLK_CLEAN + OWNER_ZERO + CLEAN_POISON + GLK_LOCK_BSS`（lock = .bss 窗口） | **DIED**（§16.2 的那次） | 擦除执行了 ✓ |

A 与 B/C 的差别只在 `lock` 的取值 ⇒ 结论：**`lock` 指向 payload 页时，链在 `[5]`
`raw_spin_trylock(&lock->wait_lock)` 失败后 `goto retry` 自旋**（设备活着、线程挂住），
或者在 `[6]` 因 `rt_mutex_owner(lock) == top_task` 直接返回；两种都表现为"存活"。

⇒ 也就是说 payload 页的前 0x20 字节**不是我假设的"全零"**：`wait_lock` 或 `owner`
被他们的页面构建写进去了（页里同时放着 `fake_w0@0x300`、`fake_task@0x400`，
0x000 段还可能放了 fops 表）。

### 16.7 下一步（有日志，一步就能定）

用 pstore 的寄存器内存 dump **直接读 payload 页的前 0x20 字节**：

1. 跑一发会崩的配置（例如 `GLK_POISON_LOCK`），崩前的 oops 会把
   `x1/x3/x25`（= `lock`）指向的内存打印出来；
2. 从 dump 里读出 `[0x00]`（wait_lock）、`[0x08]`（waiters.rb_root）、
   `[0x10]`（rb_leftmost）、`[0x18]`（owner）的真实内容；
3. 若 `wait_lock ≠ 0` ⇒ 在页面里换一个 *真正* 全零的 0x20 字节窗口作为 lock
   （例如 `base + 0xE00`，与 R 不重叠）；
4. 若 `owner ≠ 0` ⇒ 把 `GLK_OWNER_ZERO` 的写入偏移核对一遍（`LOCK_OFF + 0x18`）。

之后按 §15.14 的判据链继续：擦除执行 → 任意目标写 → `uinput_misc.fops` →
`ioctl` 从 0 变 -ENOTTY = L2b。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 16.6 有了日志之后的第一次收敛' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 16.6/16.7')
else:
    print('already')
