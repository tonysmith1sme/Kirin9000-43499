"""Append round-50: the leaked slab still holds foreign mm_structs."""
import io

DOC = r"work/cve-2026-43499-revisit.md"

NEW = """

## 33. 第 50 轮：**泄漏块里始终有"不属于我们"的 `mm_struct`**（双泄漏定量）

### 33.1 双泄漏诊断

`GLK_DOUBLE_LEAK=1`：在所有 memfd 释放之后、reclaim send 之前，再跑一次
KernelSnitch，比较两次落在哪个块、哪个槽位。

| 配置 | 第一次 | 第二次 | 结论 |
|---|---|---|---|
| 常规（未 free-all） | base `…a9f08000` slot **9**/34 | 同块 slot **9** | 块内容未被改动 |
| `GLK_FREE_ALL` | base `…1d220000` slot **16**/34 | 同块 slot **21** | **块里还有别的 `mm_struct`** |

`free-all` 之后仍能在同一块里找到*另一个*槽位的 `mm_struct` ⇒ 这个 32 KiB 块里
除了我们释放掉的 34 个对象，**还有不属于我们的 `mm_struct`**（别的进程，uid 2000 的
shell / adb 之类）。

### 33.2 为什么这一条足以解释全部现象

SLUB 的规则：一个 slab 只有在**全部对象 free** 之后才可能被丢回 buddy；
只要还剩一个别人家的 `mm_struct`，这块就永远留在 `mm_cachep` 里，**skb 不可能拿到它**。
于是：

* marker 永远不出现（页不是我们的）；
* `saved_auxv` 永远是"活"的（那是别人的 mm）；
* 8 页扫描全否；
* pipe 回收拿不到（页没回到 buddy）；
* settle / send-early / 分片几何 / 泄漏槽位校验 全部无效。

### 33.3 修法（上游正是这么做的）

上游的 ctx 布局不是随手写的：

```
prepare = 8*objs   →  先把 partial slab 灌满、逼 cache 新开 slab
spray   = 6*objs
pre     = objs-1   ┐
leak_child         ├ 三者拼成一个"整块都是我们"的 slab
post    = objs     ┘
```

即：**用 `pre(objs-1) + leak_child` 精确占满一块**，再用 `post(objs)` 占住下一块，
最后 `close(pre.memfds) + close(leak_memfd)` 才真正把那一块清空。

我们虽然比例相同，但前面 `prepare_ctx`/`spray_ctx` 的安排与它们不同（我们保留了
子进程、且总量与 `SPRAY_SCALE` 绑定），导致 leak child 落在"半我们、半别人"的块里。

⇒ 下一步：把 ctx 的**总量与顺序**对齐到 `8/6/(objs-1)/leak/(objs)`，并加一条
**"整块已空"的判据**：free-all 之后，第二次泄漏若仍能在同块找到 `mm_struct`
（不论槽位），就判定该次 `prepare_kernel_page` 失败、直接重试 —— 这条判据现在
已经可以直接写出来，用的就是本轮的双泄漏。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
