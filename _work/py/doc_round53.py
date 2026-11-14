"""Append round-53: clean oracle achieved; page still foreign."""
import io

DOC = r"work/cve-2026-43499-revisit.md"

NEW = """

## 36. 第 53 轮：判定通道终于干净了（崩在我们自己的 `getuid`），结论仍是"页不归我"

### 36.1 三处修复

1. **释放顺序**：所有别的 ctx 先放、`close(leak_memfd)` 最后（§35）。
2. **`open_memfd` 不再自杀**：泄漏子进程常常几毫秒内就扫完退出，`/proc/<pid>/mem`
   返回 EACCES，原来的 `SYSCHK` 会整轮中止。现在重试 32 次后退化为 -1。
3. **安全站**：`user_ns` 指回 `empty_zero_page`（固定合法页、恒等映射），
   于是判定从"崩不崩"变成"读到的数是多少"。

### 36.2 现在的崩溃点干净了

```
pc : from_kuid_munged+0x0/0xd0
lr : __arm64_sys_getuid+0x1c/0x28        ← 我们自己的 getuid，不再是 dubai 噪声
x8 : ffffff8087c28200                    ← cred = base+0x200（写对了）
x1 : 0                                   ← 内核读到 uid = 0
x0 : 0000007fe4a81208                    ← 内核读到 user_ns = 用户地址
```

对照我们写进页里的值：`uid = 0xabc`（`GLK_CRED_UID`）、`user_ns = 0xffffff8003d27000`。
两个都不匹配 ⇒ **`base+0x200` 仍然不是我们的 payload**，但这次是**可信的读数**，
不再被华为路径的崩溃掩盖。

### 36.3 已经排除的与剩下的

已排除：泄漏对象错（槽位校验通过）、send 长度错（已改 0x8e80）、ctx 数组尺寸错
（已改，`pre=33 post=34`）、释放顺序错（已改）、块没释放（双泄漏 `same_block=0`）。

剩下只有一件事：**reclaim 的 send 没有拿到那块刚放掉的 order-3 页**。
可能性按代价排序：

1. shaping send（在释放之前）把 page_frag 缓存"预热"成了另一块页，reclaim send 直接
   复用缓存、没有新的 order-3 分配 ⇒ 把 shaping 与 reclaim 的**发送次数**改成
   `SKB_RECLAIM_SENDS`（上游是 4）并检查 `sendmsg` 返回值；
2. 释放与 send 之间被系统分配插队 ⇒ 缩短窗口（`GLK_SEND_EARLY` 已具备）；
3. mm_cachep 的 `min_partial` 把块留在 partial 列表 ⇒ 需要释放**更多** slab
   （把 `prepare_ctx` 抬到 16 块并全部在 send 前释放）。

判定仍用本轮的干净 oracle（`uid == 0xabc` 或 `user_ns == empty_zero_page 别名`）。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
