p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 17.7 第 16 轮：盖章值确认正确，但 `[9]` 仍在 wake

新增 `stamp:` 日志（把 11 个字全部打印），实测 arm 配置：

```
arm_child pc=ffffff814e8a8f00 target=ffffff8003b7f4a8 lock=ffffff814e8a8000 base=ffffff814e8a8000
stamp: pc=ffffff814e8a8f00 right=0000000000000000 left=ffffff8003b7f4a8
       task=ffffff80036f4980 lock=ffffff814e8a8e00 prio=139 mode=arm+arm+one
```

⇒ `pc = base+0xF00`、`rb_right = 0`、`rb_left = 目标`、`task = init_task`、
`lock = base+0xE00` —— **全部与设计一致**。

但运行仍然死在：

```
pc : try_to_wake_up+0x68        lr : rt_mutex_adjust_prio_chain+0x12fc
Unable to handle kernel paging request at 00656666456e657c   ← ASCII "|enEffe"，.rodata 字符串
```

`+0x12fc` = `[9]` 的 `wake_up_process(rt_mutex_top_waiter(lock)->task)` 之后的返回点，
fault 地址是 `.rodata` 里的字符串 ⇒ 被 wake 的 `task` 指针是**字符串片段** ⇒
说明 `rt_mutex_top_waiter(lock)` 拿到的不是我们的节点。

由于 `lock = base+0xE00` 且 `+0xE18` 已写 `init_task`，`[9]` 本应走"非零 owner"分支
而不 wake。两个可能：
1. **`prepare_good_kernel_page()` 在写完 owner 之后还有一次清零/重写**，
   把 `+0xE18` 抹掉了（需要验证：payload 页在用户态是**可读的**，
   直接把 user 映射的 `0xE00..0xE20` 打出来对比即可）；
2. 链在 `[10]`–`[12]` 之后又迭代了一次，用真实 lock（owner 已被释放为 0）进入 `[9]`。

**下一步（一步定因）**：让 harness 打印 payload 页用户态映射的
`0xE00..0xE20` 与 `0xE80..0xF20` 原始字节，与 `stamp:` 日志对照 ——
即可确认 owner 到底有没有被后续步骤抹掉。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 17.7 第 16 轮' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 17.7')
else:
    print('already')
