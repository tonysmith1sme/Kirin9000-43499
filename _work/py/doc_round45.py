"""Append round-45: free-all settle sweep and the new crash path."""
import io

DOC = r"work/cve-2026-43499-revisit.md"

NEW = """

## 27. 第 45 轮：free-all 的 settle 扫描，以及"假 cred 会被别的内核路径先撞上"

| 配置 | 结果 |
|---|---|
| `GLK_FREE_ALL` settle=2000us | `x8 = base+0x200`，`x0 = 0x7ffa2e76a8`（= 该 mm 的 `AT_RANDOM+0x10`）→ 块里仍是活的 `mm_struct` |
| `GLK_FREE_ALL` settle=0us | 崩溃点**换了**：`pc : from_kuid_munged+0x0`,
`lr : dubai_find_or_register_proc_entry_locked+0x78` —— 是华为自己的 proc 注册路径在
格式化 uid 时先撞上了假 cred，而不是我们的 `getuid()`；`x1 = 0x7d0`（uid 2000） |

两条新信息：

1. **假 cred 是"全局生效"的**：换上去之后，任何读取 `current_cred()` 的内核路径
   （连华为的 proc 注册器）都会立刻按它工作。所以假 cred 必须是**完整合法**的，
   不能是"只对 getuid 够用"的半成品 —— 否则先崩的是别人。
2. settle 长短不改变块的身份：泄漏块里始终是活着的 `mm_struct`，
   所以"杀光 + 立刻 send"这一维已经排除。

### 27.1 结论与下一步的收窄

`base` 的不可能性现在有三重独立证据（marker、auxv 指纹、settle 无关），
基本可以关掉"调时序"这一整类尝试。剩下只有一条真路线：

> **让泄漏出来的 `mm_struct` 属于一个"随后必然消失"的对象。**

具体到本代码：KernelSnitch 的碰撞 futex 建在**本进程**里（`FUTEX_SZ=64GB` 稀疏映射
+ `inc_futex` 链），所以它读到的是 `current->mm` —— 也就是**跑 scan 的那个进程自己**的
`mm_struct`。当前 scan 在一个 fork 出来的 leak 子进程里跑，子进程退出后其 `mm_struct`
本应释放，但实测块里仍是活 mm（uid 2000、完整 auxv），说明**块在 send 之前又被新的
mm_struct（我们自己的 spray 子进程）占回去了**。

所以最小可行改动不是"再等一会儿"，而是：

1. **先建好所有 spawn，再 scan**，spawn 完成后**不再 fork**，让 leak 子进程的 mm 成为
   该块最后一个对象；
2. leak 子进程 `waitpid` 之后**立刻** send（把 `prepare_skb_payload` 移到大 spray
   之前，或用预构建页面）；
3. 判据不变：marker oracle（`x0 == 0x474c4b4d41524b31`）。

这一改动的风险是攻击关键路径（`prepare_kernel_page` 的顺序），需要
`cmp_disasm` + 真机门禁；因此下一轮先只做"扫描与 fork 的先后"这一处，
并保留 `GLK_FREE_ALL` 作为对照。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
