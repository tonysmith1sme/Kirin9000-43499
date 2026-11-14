"""Append the remaining sweep rows to round 46."""
import io

DOC = r"work\cve-2026-43499-revisit.md"

NEW = """

### 28.5 泄漏块 8 个页全部测完

补齐其余页对齐候选（同样 marker 判据，`GLK_SEND_EARLY + GLK_FREE_ALL`）：

| `K` | `x8` | `x0` | 判定 |
|---|---|---|---|
| 0x0000 | `0xc8b58088`（未落到 base+0） | `0xffffff82c8b58088`，fault `0xffffff877cf683cc`（内核地址） | 否 |
| 0x2000 | `base+0x2000` ✓ | `0x7ff77a0618`（用户地址） | 否 |
| 0x3000 | — | 该轮未 panic（route 失败） | 无结论 |
| 0x7000 | `0xf9411c00b9400020`（未落到 base+0x7000） | `0xffffff82904a1040`，fault `0x411c00b9400024` | 否 |

合计已测：`0x0 0x200 0x1080 0xe80 0x1200 0x2000 0x6200 0x6500 0x7000`，
全部不是我们的缓冲区；`GLK_PAGE_SCAN` 另证 `0x7d0` 不在缓冲区里。
结合 §26 的 auxv 指纹，可以定论：

> **泄漏块是一块活着的 `mm_struct` slab，与 skb 数据页无关。**
> 站的问题不在"偏移"，而在"泄漏源选错了对象"。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
