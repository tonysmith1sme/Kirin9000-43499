p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 21.15 第 33 轮：区间求交也返回 0 票，但**纠正了一个关键假设**

把投票改成"区间求交"（对每个采样 IP × 每个候选函数区间，求出使
`ip-base-slide ∈ [start,end)` 的 2 MiB 对齐 slide，再计数），实测 **`votes=0`**。

这次的诊断数据非常有价值：

```
raw=0xf0ffffed98374208  tagged=0xffffffed98374208
```

⇒ `IP - kImageTextBase ≈ 0x2d98374208`（≈ 195 GB）。

**之前我一直假设 KASLR slide 最多 ~2 GB —— 这个假设是错的。**
本机 slide 可以到上百 GB（pstore 里那次 oops 反解出来的是 `0x1e52480000` ≈ 121 GB），
所以：

* "slide 很小"的隐含假设导致我用 `slide < 2GB` 的窗口做筛选与对齐检查，
  于是所有候选都被筛掉 ⇒ `votes=0` 是**筛选条件写错**，不是采样有问题
  （采样本身是好的一直都是 936 个样本）；
* 正确的做法：**不要对 slide 的大小设上限**，直接对每个采样 IP 求
  `delta = ip - kImageTextBase`，然后看 `delta - off` 是否 2 MiB 对齐
  （off 取候选函数区间内任意值），从而得到候选 slide 集合。

### 21.16 结论

43499 目前：

* **写**：确定性可用（毒值必崩、良性存活、任意目标 store 执行）；
* **读回效果**：payload 页原理上不可读回（skb 已回收）⇒ 必须靠 `.data` 软量；
* **slide**：perf 采样稳定拿到 IP，**唯一剩余问题是对齐/筛选逻辑**（新的假设已纠正：
  slide 可达上百 GB）。

⇒ 下一步很小也很明确：把候选 slide 的筛选窗口去掉上限，用
`(delta - off) % 0x200000 == 0` 直接判对齐，再投票；拿到 slide 后立刻用
`sysctl_bootid` 的可读回执确认，然后打 `uinput_misc.fops` 即 L2b。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 21.15' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 21.15/21.16')
else:
    print('already')
