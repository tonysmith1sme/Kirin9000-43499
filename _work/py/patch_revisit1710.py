p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 17.10 第 18 轮：payload 页字节直接读出来了（用户态可读）

payload 是 `skb_buf()` 用户缓冲，所以窗口内容可以直接打印。实测（arm 配置）：

```
page e00=0 e08=0 e10=0 e18=ffffff801a33cc40  e80=0 e88=ffffff8359250300  f00=0 f10=0
```

* `lock` 窗口 `0xE00..0xE18` **完全符合要求**：`wait_lock=0`、`waiters.rb_root=0`、
  `rb_leftmost=0`、`owner=<真实 task>` ✓
* `parent` 窗口 `0xF00/0xF10` 也是 0 ✓
* `0xE88` 非零（= `payload_base+0x300`）⇒ **`R = 0xE80` 的邻域不干净**，
  只在 clean 形状里用到 `R`，arm 不用 ✓ 但意味着 clean 形状的 `R` 要挪（如 0xE60）

### 17.11 wake 的精确指令与真因

`[9]` 的调用点（反汇编 `rt_mutex_adjust_prio_chain+0x12fc` 附近）：

```
+0x12e8: b.eq   ...            ; if (prerequeue_top_waiter == top_waiter) skip
+0x12ec: ldr  x0, [x8, #0x30]  ; x0 = top_waiter->task
+0x12f0: mov  w1, #3
+0x12f8: bl   try_to_wake_up
```

`try_to_wake_up` 里：

```
+0x60: add  x8, x19, #0x9d0     ; x8 = task + 0x9d0
+0x64: ldar x8, [x8]            ; x8 = *(task + 0x9d0)   ← 读到 0
+0x68: ldr  x8, [x8, #0x8]      ; **FAULT at 0x8**
```

⇒ 我们传入的 task（真实泄漏的 owner task 也一样）在 `+0x9d0` 上就是 0
⇒ **任何我们能命名的 task 都过不了这个 wake**，所以正确方向不是"换 task"，
而是**不让链走到 `[9]` 的 wake 分支**。

而 `owner` 在 `0xE18` 上明明是真实的非零值 ⇒ 说明**链在这一次已经不是用我们的页锁**
（`[12]` 之后又迭代了一次，用的是真实 lock，其 owner 已被释放成 0）。

**因此下一步只有两条**：
1. 让链在第一轮就结束：把 `owner` 换成**我们自己（glkC）进程的 task**，
   使 `[11]` 的 `rt_mutex_setprio` 无害、`[12]` 的 `task_blocked_on_lock` 返回 NULL；
2. 或者在 `[12]` 之前把它挡住：把 `next_lock`（= `task_blocked_on_lock(owner)`）
   变成 NULL —— 需要 owner 是一个"不在任何锁上等待"的 task（`init_task` 不行、
   alias 不正确；真实但空闲的 task 需要泄漏）。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 17.10' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 17.10/17.11')
else:
    print('already')
