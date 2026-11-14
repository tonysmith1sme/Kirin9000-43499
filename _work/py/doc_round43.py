"""Append the round-43 finding: the leaked block still holds a live mm_struct."""
import io

DOC = r"work\cve-2026-43499-revisit.md"

NEW = """

## 25. 第 43 轮：**泄漏到的块里是活着的 `mm_struct`——reclaim 从未发生**

### 25.1 白送的 64 字节读取

oops 会打印 `X8: <cred 地址>` 之后的 0x40 字节。把 `pc` 写进 `task->cred`
之后 panic，这 64 字节就是 `pc` 处的内容 —— 等于每次重启换一次"读 64 字节"。

`K=0x200`（模型地址 `base+0x200`）实测：

```
X8: 0xffffff82d8480180:
0180  00000006 00000000 00001000 00000000 00000011 00000000 00000064 00000000
01a0  00000003 00000000 b9f2a040 00000061 00000004 00000000 00000038 00000000
01c0  00000005 00000000 0000000c 00000000 00000007 00000000 c53d6000 00000079
01e0  00000008 00000000 00000000 00000000 00000009 00000000 b9f9f9d0 00000061
0200  0000000b 00000000 c222a680 ffffff82 0000000c 00000000 000007d0 00000000
0220  0000000d 00000000 000007d0 00000000 0000000e 00000000 000007d0 00000000
0240  00000017 00000000 00000000 00000000 00000019 00000000 c2ed2a28 0000007f
0260  0000001a 00000000 00000000 00000000 0000001f 00000000 c2ed5ff0 0000007f
```

按 u64 对读出来是 **`auxv`**：

| 键 | 含义 | 值 | 解读 |
|---|---|---|---|
| 6 | `AT_PAGESZ` | 0x1000 | 4 KiB 页 |
| 3 | `AT_PHDR` | 0x61b9f2a040 | PIE 装载基址 |
| 4 / 5 | `AT_PHENT` / `AT_PHNUM` | 0x38 / 0xc | 标准 |
| 7 | `AT_BASE` | 0x79c53d6000 | 动态链接器基址 |
| 9 | `AT_ENTRY` | 0x61b9f9f9d0 | 入口 |
| 11/12/13/14 | `AT_UID`/`AT_EUID`/`AT_GID`/`AT_EGID` | 0x7d0 = **2000** | shell 的 uid |

这正是 `struct mm_struct` 末尾的 `unsigned long saved_auxv[AT_VECTOR_SIZE]`。
两个结论同时成立：

1. KernelSnitch 泄漏的东西确实是 `mm_struct`（原先的假设对）；
2. **这块 `mm_struct` 在 panic 那一刻仍然活着** —— 它的 `saved_auxv` 没被回收、
   没被覆盖，uid 还是 2000。

### 25.2 由此定死故障点

`base = leaked & ~(ORDER3-1)` 之后，`prepare_kernel_page()` 期望：
泄漏块所属进程被杀 → order-3 块整块释放 → skb 数据页落到该块。
实测 `saved_auxv` 完好 ⇒ **块从未被释放** ⇒ skb 根本不可能在那里。
所以 `base+K` 对于任何 K 都不是我们的页 —— 与 §24 的四个候选点一致。

### 25.3 顺带一个硬结论：这个原语写不出 uid 0

两次 store 形态是 `*T = pc` 与 `*(pc+8) = T`，而 `pc` 必须本身可写
（否则 side store 触发 "write to read-only memory"）。因此：

> **写入的值只能是"某个可写内核地址"。** 不能写 0、不能写 `0x1ffffffffff`。

于是"就地改真 cred"这条路也断了：`cred->uid` 是 u32，写 8 字节只会得到
地址的低 32 位（如 `0xe23b0000`），要拿到 0 需要 `pc ≡ 0 (mod 2^32)`，
在线性映射里找不到这样的可写地址。

⇒ **站（内容归我 + 地址可知的内核页）不是"更省事的路"，而是唯一的路。**
cred 换用、L2b/fops、kread 三条路全部压在它上面，这一点现在是被证明的，
不是推测的。

### 25.4 下一步（把 reclaim 变成真的）

1. **泄漏与释放必须对齐**：让泄漏到的那个 `mm_struct` 的主人在 send 之前死掉。
   现在明显不是（auxv 还活着）。做法：把泄漏值与该轮 `prepare_ctx/spray_ctx`
   的子进程逐一对应（每个子进程单独泄漏一次），或者"泄漏后全杀 + 再等
   `/proc/slabinfo` 的 mm_struct 活跃数下降"再 send。
2. **别让窗口被抢占**：释放到 send 之间本机有 blackbox/hisysevent 在分配，
   很容易把块抢走。要"释放后立刻 send"，并在 send 后**立刻用 marker oracle
   验证**（判据已经现成）。
3. 站一旦可信，§23 的 cred 布局与 §23.2 的 SID 已经就绪，一条命令兑现。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
