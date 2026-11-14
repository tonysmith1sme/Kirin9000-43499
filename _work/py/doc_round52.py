"""Append round-52: release order now puts the leaked slab last."""
import io

DOC = r"work/cve-2026-43499-revisit.md"

NEW = """

## 35. 第 52 轮：释放顺序改为"泄漏块最后"，仍不中

### 35.1 改动

`GLK_FREE_ALL` 原来跑在 `close(leak_memfd)` **之后**，于是 `prepare_ctx` 的 8 个 slab
最后被放回，buddy 的 LIFO 会把那 8 块先给出去 —— 泄漏块排在后面，永远轮不到。
现在把整段释放（pre/post/spray/prepare）移到 `close(leak_memfd)` **之前**，
让泄漏块所在 slab 成为 send 前最后一个交还给 buddy 的 order-3 页。

日志顺序已正确：

```
leak check: base=0xffffff8344e38000 off=0x1680 slot=6/34 aligned=1
free-all:   released every spray mm, settling 2000us
second leak: base=0xffffff830b8a8000 (first 0xffffff8344e38000) slot=2 same_block=0
[spray] payload ready send=0x8e80 delta=-3712 +2462ms
```

（`same_block=0` 继续保持：泄漏块确实离开了原地。）

### 35.2 结果

panic 仍在 `from_kuid_munged+0x0`（`lr: dubai_process_notifier+0x338`），
`x1 = 0x7d0`（uid 2000）、`x0 = 0`（`user_ns` 为 NULL）⇒ `base+0x200` 处仍不是我们的
payload（我们的 fake cred 是 uid 0 且 `user_ns` 为 marker）。

### 35.3 一个必须承认的观测障碍

`dubai_process_notifier` / `dubai_find_or_register_proc_entry_locked` 这两条华为路径
会在**任何 fork/exec 通知**里读 `current_cred()`，于是 fake cred 一旦装上，它们往往
**先于我们自己的 `getuid()`** 崩掉。这让"页是否归我"的判定被噪声覆盖。

因此下一轮先做一个**安全站**：把 fake cred 的 `user_ns` 指到 `empty_zero_page`
（固定合法页、恒等映射），这样：
* 页若是我们的 → `getuid()` 返回 0，且 dubai 路径读 `uid` 也不崩；
* 页若不是我们的 → `getuid()` 返回 `*(base+0x204)` 的低 32 位（可读的数字），
  而不是立刻 panic。

这样就能把"页归属"从"崩不崩"变成**一个可打印的数字**，一次冷启一票，判定成本大降。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
