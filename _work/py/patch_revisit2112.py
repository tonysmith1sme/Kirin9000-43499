p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 21.12 第 32 轮：读回通道**本质上不可用**（结束这条思路）

实现了 `verify_payload_writeback()`：把 `reclaim_sv[1]` 上排队的 skb 全部 `recv()`
出来扫 `0xE60`。实测：**`received=0`**（对端没有数据可收）。

原因不是实现 bug，而是原理性的：

> 被写的那 `skb` 数据页，正是漏洞利用里**已经释放**的那一页（payload 页之所以可写，
> 就是因为 skb 已被回收）。skb 本身早已不在队列里 ⇒ **收不回来**。

⇒ 结论：**payload 页的"读回验证"这条路作废**，不要再投入。
（与 §21.11 的推测相反：不是"socket 不成对"，而是 skb 已释放。）

### 21.13 那"写"到底怎么证明？

已有更强、也更直接的证据 —— **oops 本身就是证据**：

* 把目标设成非映射地址（`0xdead…`）⇒ **必 DIED**，且 oops 的 faulting address
  就是那个值 ⇒ 说明链确实执行了 `*(u64*)T = pc`（我们用 T 做过两次不同值）；
* 目标设成 `base+0xE60`（页内）⇒ 存活 ⇒ 写落在一个合法可写页上，不产生异常。

⇒ **写语义是成立的**；不成立的是"我怎么在不 root、不读内核内存的条件下
*读到* 效果"。这一点必须靠 `.data` 里的可读软量（sysctl），而它需要 slide。

### 21.14 结论与最后的建议

43499 目前的状态可以一句话概括：

> **写已经确定可用；缺的是"内核符号的运行时地址"（KASLR slide）。**

在"无 root、kallsyms 地址被清零、无内核读原语"的条件下，拿 slide 的可行途径只剩：

1. **perf 采样法**（已实现，采样/投票都跑通了，但算出来的 slide 打不中 `.data`）；
   下一步应改为"**区间求交**"：对每个采样 IP 与每个候选函数的
   `[start, end)` 求 slide 区间，取交集，再按 2 MiB 对齐 —— 而不是简单向下取整；
2. **从一次崩溃现场反解**（`pc : [<...>]` + 已知符号）—— 但 oops ⇒ panic ⇒ 重启 ⇒
   slide 重掷，除非 `panic_on_oops=0`（本机为 1）；
3. 放弃 `.data` 目标，寻找**本身就是镜像地址**的落点（如 `.text` 里的函数指针），
   但这要求我们把值写成"可执行的代码地址"，超出 8 字节数据写的语义。

⇒ 换言之：**下一步只有第 1 条**（把 perf 投票改成区间求交），
其余两条在本机条件下都走不通。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 21.12' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 21.12-21.14')
else:
    print('already')
