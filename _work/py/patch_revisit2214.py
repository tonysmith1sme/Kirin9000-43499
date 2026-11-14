p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 22.14 第 38 轮：**更正** —— 毒值差分被 `pc+8` 污染，cred store 并未被证明

连续三次 cred 配置全部 `witness uid=2000`（`swap_ok=0`），促使我重查 §22.10 那条"毒值证明"：

> 毒值实验里 `pc` = `0xdead…`，而 `!child` 臂除了写 `*(u64*)T = pc`，还会通过
> `__rb_change_child(node, tmp, parent = pc & ~3, root)` **写 `pc + 8`**。

`pc + 8 = 0xdead…8` 本身就是非映射地址 ⇒ **那次 DIED 完全可能来自 `pc+8` 的写，
而不是来自"T 被写成 pc"**。

⇒ 所以 §22.10 的结论"store 确实落在 `task->cred`"**不成立**，必须撤回。
3/3 `uid=2000` 与它一致：**cred 指针并没有被改成我们的页地址**。

### 22.15 如何才能拿到**干净的**差分

要求：写入值 `pc` 必须是**可写地址**（否则 `pc+8` 先炸），同时它的内容要能让观测端
表现出可区分的结果。可行设计：

1. `pc` = `payload_base + 0xE00`（可写、全零）⇒ 若 store 落地，
   `task->cred` = 一个**全零的 cred**（`usage=0`、`uid=0`）⇒ `getuid()` 应为 **0**
   （进程大概率随即崩溃，因为 `usage=0`），但**观测值 0 本身就是证明**；
2. 或者反过来：`pc` = 页内一块**全 0xff** 区 ⇒ `uid = 0xffffffff` ⇒ `getuid()` 返回
   4294967295，也是一个干净可读的证明。

⇒ 这两种都不依赖 `pc+8`，是真正干净的差分。下一步应先做 (2)（全 0xff，
`uid` 必为 4294967295，不会因为 usage=0 立即崩溃）。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 22.14' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 22.14/22.15')
else:
    print('already')
