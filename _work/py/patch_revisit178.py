p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 17.8 第 17 轮：`[9]` wake 的三个变体都试过，仍未收敛

| 变体 | `waiter->task` / `owner` | 结果 | oops 摘要 |
|---|---|---|---|
| A | `task = init_task(alias)`，owner = 真实 owner | DIED | `x0 = ffffff80036f4980`，`try_to_wake_up+0x68` 的 `ldr x8,[x8,#8]` 读 NULL+8 ⇒ **alias 版 init_task 的那个指针字段是 0**（alias 不是真正的 init_task） |
| B | `task = init_task(alias)`，owner = init_task | DIED | 同上 |
| C | `task = race.owner_task`（真实 owner），owner = 真实 owner | DIED | `x0 = ffffff82cc65beb0`（不是 task_struct 的形状），同一指令 |

三次都停在 `rt_mutex_adjust_prio_chain+0x12fc`（= `[9]` 的
`wake_up_process(rt_mutex_top_waiter(lock)->task)` 之后）⇒ 说明:

* `rt_mutex_owner(lock)` 仍然读到 0（或 `!owner` 判定为真），所以 wake 被执行；
* 也就是说 **`lock`（= page+0xE00）的 `+0xE18` 上并没有我们写的 owner**。

⇒ 最可疑的一步：`prepare_good_kernel_page()` 之后还有代码（或 fops 表构建）
覆盖了 `0xE00` 区域（`FOPS_TABLE_OFF` 很可能就在 0xE00 附近）。

**验证方法（不需要内核读）**：payload 页在用户态可读 ⇒ 直接打印用户映射的
`0xE00..0xE20`、`0xE80..0xF20` 原始字节，与 `stamp:` 日志对照。

### 17.9 本轮结束时 43499 的定级

* **稳定可重复**：触发器、盖章、擦除 + 8 字节写（良性存活 / 毒值必挂）；
* **未解决**：任意目标臂的 `[9]` wake（等价于"锁的 owner 字段没能生效"）；
* **下一步只有一件事**：读 payload 页用户态字节，确认 `0xE18` 是否被覆盖，
  然后换一个不被覆盖的窗口（例如把 lock 放到 0xE40、owner 在 0xE58）。

按目前证据，这一条修好后，任意目标写即可成立；L2b（`uinput_misc.fops` + `ioctl`
判据）已全部备好。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 17.8 第 17 轮' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 17.8/17.9')
else:
    print('already')
