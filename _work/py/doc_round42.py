"""Append the round-42 sweep results to the 43499 revisit log (UTF-8 safe)."""
import io

DOC = r"work\cve-2026-43499-revisit.md"

NEW = """

## 24. 第 42 轮：页身份扫描（marker oracle）——`base` 不是我们的页

### 24.1 oracle 的构造

`getuid()` 的第一条指令就是 `ldr x0,[cred,#0x88]`，接着 `from_kuid_munged`
的第一条指令是 `ldr w8,[x0]`。所以只要把**一个不可能自然出现的 64 位数**
塞进 forge cred 的 `user_ns` 槽（`GLK_CRED_NS_MARK=474c4b4d41524b31`），
oops 的 `x0` 就等于它 —— **这位数出现 = 内核读到的确实是我们这份缓冲区**。
未写入的内核内存不可能凑出 `0x474c4b4d41524b31`，所以这个判据是硬的。

配合 `GLK_TARGET_TASK_CRED`（把 `pc` 写进 `task->cred`），扫 `pc = base + K`
就等价于扫"我们的页在 `base` 的哪一侧、偏多少"。

### 24.2 结果（每个候选点一次冷机重启）

| `K` | `x8`（写进去的 cred） | `x0`（内核读到的 user_ns） | 判定 |
|---|---|---|---|
| 0x200 | `base+0x200` ✓ | `0x7fe3440bd8` / `0x7fef54dfa8`（**用户态指针**） | 不是我们的页 |
| 0x1080 | `base+0x1080` ✓ | `0x7d0`（= 2000，**跨三次泄漏恒定**） | 不是我们的页 |
| 0xe80 | `base+0xe80` ✓ | `0xd84e6ae32c6c3000`（非规范地址） | 不是我们的页 |
| 0x8200 | — | （那一轮二进制被重启吞掉，无效） | 待测 |

`x8` 每次都精确等于 `base+K` ⇒ **写原语与目标算术都没问题**；
`x0` 从来不是 marker ⇒ **`base+K` 处的字节不是 `skb_buf()` 的内容**。

`GLK_PAGE_SCAN` 另外证明：`0x7d0` 在我们 64 KiB 缓冲区里**一次都不出现**
（`hits=0`），而 `K=0x1080` 时内核读到的正是 `0x7d0` —— 两边的页根本不是同一页。

### 24.3 结论：断点在"站"，不在 LSM / 不在偏移

把 §23 和本轮合起来，43499 在本机的能力可以精确地写成：

| 能力 | 状态 |
|---|---|
| 确定性触发 + 确定性盖章 | ✅ |
| 任意目标 8 字节写（值必须是一个**可写地址**） | ✅ 已证（含 `pc+8` 副作用） |
| 把 `task->cred` 指向任意地址（进程立刻按它运行） | ✅ 已证（三次 `x8 == pc`） |
| **一个"内容归我、地址可知"的内核页** | ❌ **本轮的结论：`base` 不是那个页** |
| LSM blob | ✅ 不再是问题（页内 blob + 自选 SID） |

关键连带结论：这个写原语**只能种指针**（值被限制为可写地址），
所以除了"指向一块别人已经写好的内存"，唯一出路就是**页站**：
页内字节任意（用 skb/pipe 拷进去）、地址已知（用泄漏拿到）。
站不可信 ⇒ cred、fops/L2b、kread 三条路**同时**停在同一处。
这也解释了为什么 L2b 与 kread 的收益评估可以一句话收敛：
它们都排在"页站"之后，而页站现在被证明是坏的。

### 24.4 下一步（唯一的真问题）

1. **核实 reclaim**：`prepare_kernel_page()` 泄漏 `mm_struct` → 杀子进程释放
   order-3 块 → 期望 skb 数据页落进那个块。现在实测不成立。要么块没被整块释放
   （块里还有活对象），要么 skb 根本没拿到它。判据已经现成：marker oracle，
   一个候选点一次冷启。
2. **换站**：`msg_msg` / `pipe_buffer` 这类"我们自己填内容"的持有者，配一次
   针对**该 slab** 的泄漏（KernelSnitch 目前只落 `mm_struct`）。
3. 站一旦可信，cred 一条命令兑现：
   `GLK_CRED_FAKE=78 GLK_PARENT_PAGE_OFF=<0x1080-d> GLK_TARGET_TASK_CRED=1`
   （marker oracle 会先把 `d` 标定出来）。

### 24.5 本轮工具

* `GLK_CRED_UID`：uid 写成任意值，作"页是否是我的"的辅助判据；
* `GLK_CRED_NS_MARK`：user_ns 写成一个不可混淆的 64 位 marker，主判据；
* `GLK_PAGE_SCAN`：在 64 KiB 缓冲区里搜一个值，证明"内核读到的数不在我的缓冲区里"；
* `_work/py/page_sweep.py`：自动冷启 → 跑一个候选点 → 解析 pstore 的 `x0/x8` → 判定。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
