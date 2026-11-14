p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 21.10 第 31 轮：**读回通道选错了**（0/8 的结论无效）

用页内目标 + 用户态读回跑了 8 次，结果 `e60` 全为 0（`hits=0/8`）。但这个结论**不成立**，
原因很直接：

> payload 的内容是先写进**用户态缓冲** `skb_buf()`，再 `send()` 让内核**拷贝**进 skb。
> `base` 指向的是 **skb 的数据页**，而 `g_payload_user` 指向的是**用户态原件** ——
> 两者是**不同的物理页**。

⇒ 通过 `base+0xE60` 写进去的字节，**不可能**出现在我们读的用户缓冲里；
`hits=0/8` 只证明"读回通道不对"，**不能**证明"写没发生"。
（这也解释了它与"毒值目标必 DIED"的矛盾：那次写确实发生了。）

### 21.11 正确的读回通道

既然 `base` 是 **skb 数据页**，那就**把 skb 收回来读**：

1. payload 使用的 socket 若是 socketpair/成对 socket，链跑完后由对端 `recv()`；
2. 收到的字节里 `0xE60` 处应当等于 `pc`（= `base+0xF00`）；
3. 这一步成功 = **写语义端到端闭环**，且完全不需要 slide。

若当前 socket 不是成对的（只是 `send` 到外部），则改用 `MSG_PEEK`/对端监听，
或在构造阶段让 socket 成对。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 21.10' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 21.10/21.11')
else:
    print('already')
