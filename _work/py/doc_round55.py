"""Append round-55: frag order confirmed 3; more sends do not help."""
import io

DOC = r"work/cve-2026-43499-revisit.md"

NEW = """

## 38. 第 55 轮：静态确认分片页是 order-3，多发几次 send 无效

### 38.1 `skb_page_frag_refill` 的分片阶数（静态）

```
ffffffc011bc88e0:  mov w9, #0x2000
ffffffc011bc88f0:  mov w1, #0x3          ← order = 3（32 KiB）
ffffffc011bc88fc:  bl  __alloc_pages_nodemask
```

⇒ skb 的数据页确实是 **order-3**，`SKB_DATA_DELTA=-0xE80` + `SKB_RECLAIM_SIZE=0x8E80`
这套线性模型是对的。**页几何这一层可以彻底关掉。**

### 38.2 多发 send 无效

`GLK_RECLAIM_SENDS=12`（布局不变，链正常跑完并崩在 `__arm64_sys_getuid`）：

```
reclaim send 0..11 : 36480 / 0x8e80, errno=0     ← 12 次完整发送
x8 = ffffff82a0410200 (= base+0x200 ✓)
x1 = 0        （写的是 0xabc）
x0 = 0x7ff4daf748 （写的是 empty_zero_page 别名）
```

12 次 order-3 分配都没能拿到泄漏块 ⇒ **块根本没进 buddy**，不是"抢不过"。

### 38.3 结论（本轮终点）

站的四件事已经三件半就位：

| 条件 | 状态 |
|---|---|
| 泄漏是合法 `mm_struct` 槽位 | ✅ (slot/34 aligned=1) |
| send 长度 = 0x8E80、分片 order-3 | ✅ 静态 + 运行时双证 |
| 释放顺序（泄漏块最后） | ✅ |
| ctx 数组几何（pre=33 / post=34） | ✅ |
| **被释放的 slab 真正回到 buddy** | ❌ 只有这一步还没成 |

而抬 slab 数（`GLK_PREPARE_SLABS=24`，816 个持有者）虽然能超过 `min_partial`，却把
payload 落点一起改了，链在 `remove_waiter → rt_mutex_adjust_prio_chain` 内部崩掉。
**"抬到超过 min_partial" 与 "payload 落点对齐" 必须同时成立**，这是下一步唯一的活。

### 38.4 台面状态

* 本轮所有改动都在 `GLK_*` 开关后面，默认行为与上游一致；
* 判定通道干净（`__arm64_sys_getuid` + uid/userns 两个数字）；
* 剩余工作纯粹是 SLUB 参数与布局联调，每次冷启约 90 秒一票。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
