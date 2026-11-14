"""Append round-54: reclaim sends all land, SLUB discard knob added."""
import io

DOC = r"work/cve-2026-43499-revisit.md"

NEW = """

## 37. 第 54 轮：send 全部落地，问题定位到 SLUB 的 `min_partial`

### 37.1 发送侧已排除

加了每次 send 的日志：

```
leak check: base=0xffffff83190a0000 off=0xf00 slot=4/34 aligned=1
reclaim send 0: 36480 (want 0x8e80) errno=0
reclaim send 1: 36480 (want 0x8e80) errno=0
reclaim send 2: 36480 (want 0x8e80) errno=0
reclaim send 3: 36480 (want 0x8e80) errno=0
```

4 次都完整发送（0x8E80 = 36480），所以**页分配确实发生了**，短写/ENOBUFS 之类的
可能全部排除。可判据仍是：

```
x8 = base+0x200  ✓   x1 = 0（写的是 0xabc）   x0 = 0x7fc72c5218（写的是 empty_zero_page 别名）
```

⇒ send 拿到了**别的**空闲块，泄漏块没进 buddy。

### 37.2 唯一剩下的解释与开关

SLUB 对**空 slab** 的处理是：`min_partial` 以内的空 slab 留在 cache 的 partial 列表里，
只有**超出部分**才会 `discard_slab()` 还给 page allocator。我们一共只造了约 14 块，
很可能全被留下 —— 这正好解释"块内容变了（双泄漏换块）但 send 拿不到"。

因此加了 `GLK_PREPARE_SLABS=<n>`（默认 8，按 slab 数给 prepare_ctx），
把总量抬到 24 块再全部在 send 前释放，逼出 discard。

`GLK_PREPARE_SLABS=24` 实测这一轮链在
`rt_mutex_adjust_prio_chain ← remove_waiter` 崩了（`pc` 落在链内部），
说明 816 个持有者把堆布局改得太多，payload 页与链期望的位置脱节 —— 这是**布局敏感**，
不是站的问题。下一轮要在"抬 slab 数"的同时把 payload 的落点重新对齐（或用
marker 在校验页之后再跑链）。

### 37.3 当前状态一句话

站的四个必要条件里，**泄漏正确、send 正确、释放顺序正确、数组尺寸正确**都已就位，
只剩"让被释放的 slab 真正回到 buddy 并被这次 send 取走"。这是纯粹的 SLUB 参数工程，
判据（uid/userns 数字）与开关（`GLK_PREPARE_SLABS`、`GLK_FREE_ALL`、`GLK_SEND_EARLY`）
都已现成。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
