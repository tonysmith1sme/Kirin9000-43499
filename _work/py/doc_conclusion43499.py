"""Final conclusion for 43499: revisit log §29 + value-assessment §6."""
import io

REVISIT = r"work\cve-2026-43499-revisit.md"
ASSESS = r"work\cve-value-assessment-nop-an00-v2.md"

R = """

## 29. 结论（2026-11-14 23:1x）：43499 在本机的上限

### 29.1 已证明的能力（每条都有 pstore 或反汇编证据）

| 能力 | 证据 |
|---|---|
| 确定性触发 + 确定性盖章 | pipe 握手后 3/3 |
| **任意目标 8 字节写**，值是"可写内核地址" | 干净差分（值可写 / 目标只读 → oops 精确命中） |
| `pc+8` 的连带写（`__rb_change_child`） | 同上 |
| 把 `task->cred` 指向任意地址、进程立刻按它运行 | 四次 oops 的 `x8 == pc` |
| KASLR slide | perf `PERF_SAMPLE_IP` + 75,680 符号投票 |
| `struct cred` 精确布局 | `__arm64_sys_getuid`（uid 0x04 / user_ns 0x88）、
`security_cred_free`（security 0x78）、`init_cred` 字节（user 0x80 / groups 0x90） |
| LSM 可控 | blob 指针自选、`sid` 自选（0 全拒，1 = kernel） |
| 泄漏 | KernelSnitch 稳定给出一个 `mm_struct` 地址 |

### 29.2 已证明不可能的三件事

1. **镜像符号不可写**：`.data`/`.bss`/`empty_zero_page` 全部 "write to read-only
   memory" ⇒ `misc.fops`/`ashmem` 站（L2b）、`modprobe_path`、`selinux_enforcing`
   全部不可达。**L2b 在这台设备上不是"难"，是不可达。**
2. **写原语写不出 uid 0**：两次 store 的值只能是"可写地址"或"目标地址"，
   两者都是地址；`cred->uid` 是 u32，只会得到地址低位。所以不能就地改真 cred，
   也不能自造 cred 的整数域（usage/caps）。
3. **没有可控内容的已知地址页（站）**：KernelSnitch 泄漏到的块经三种独立判据
   （marker、`saved_auxv` 指纹、8 个页逐页扫描）确认**不是** skb 数据页；
   该块里始终是活着的 `mm_struct`。而 `mm_struct` slab 只有在**整块对象全释放**
   后才会还给 buddy，泄漏到的那个 slab 通常含有我们无法释放的系统进程 mm。

⇒ **cred 换用、L2b/fops、kread 三条路同时停在同一处：缺一个"内容归我 + 地址可知"
的内核页。** 这是结构性结论，不是调参问题（settle / send-early / 分片几何 /
页对齐扫描四类共 12 次冷启全部否定）。

### 29.3 若还要往前，只有两件正经工作

1. **重做泄漏-释放配对**：让泄漏出的 `mm_struct` 与"整块被我们释放的 slab"是同一个
   slab，且该 slab 在 send 前一刻全部对象都已 free。工作量：重写
   `prepare_kernel_page` 的 spray/leak 配对（KernelSnitch 的碰撞对象要在专用子进程里，
   并按 slab 分组分配/整组释放）。
2. **换站**：`msg_msg` / `pipe_buffer`（内容天然由我们写）+ 针对该 slab 的泄漏。
   没有现成泄漏面，等于新做一个原语。

两者都是"天"级，且第 2 条仍要回到第 1 条的问题上（地址）。

### 29.4 建议

本机（NOP-AN00 / HarmonyOS 3.0.0 / 5.10.43 / uid 2000 / SELinux enforcing /
镜像全只读）上，**43499 的价值是"研究级"**：它把一个真实 CVE 推到了
"写通、且已证明写不出提权所需的值"的硬边界，并顺带产出了三件可复用资产：

* `struct cred` 的精确运行时布局（含 `security` 偏移）与 `task->cred` 偏移；
* "值必须是可写地址"这一写原语语义（决定了后续所有利用形态）；
* 一套**每次冷启读 64 字节内核内存**的判据（oops 的 `X8` 窗口 + marker oracle），
  对任何"需要确认某个地址里是谁"的实验都直接可用。

不建议继续投入；若要继续，先做 29.3 第 1 条，并按"整块对象全释放"重新设计。
"""

A = """

---

## 6. 43499 定论（2026-11-14 23:1x，补上一个已过期的判断）

本文档 §5 第 3 条原写"43499 只等观测面"。这一条**已过期**：观测面问题已经解决
（`/sys/fs/pstore/console-ramoops-0` 可读，oops 文本连同寄存器与 64 字节内存窗口
都能拿到），本轮据此把 43499 推到了硬边界：

| 项 | 结论 |
|---|---|
| 触发 / 盖章 / 任意目标 8 字节写 | ✅ 全部实测成立 |
| 写值的语义 | **只能是"可写内核地址"** ⇒ 写不出 0、写不出 caps |
| 镜像符号 | 全只读 ⇒ `misc.fops`（L2b）、`modprobe_path`、`selinux_enforcing` **不可达** |
| cred 布局 / `task->cred` | ✅ 反汇编定死（security 0x78、user_ns 0x88、cred 0x800） |
| LSM | ✅ 不再是障碍（blob 与 sid 都由我们给） |
| **可控内容的已知地址页（站）** | ❌ **缺**。KernelSnitch 泄漏的是"自己人的 `mm_struct` 块"，
三条独立判据（marker、`saved_auxv` 指纹、8 页逐页扫描）确认它不是 skb 数据页 |
| 因此 | **cred 换用 / L2b / kread 三条路同时卡在同一处；本机 43499 的上限是
"任意指针写"，不是提权** |

对照其余四个 CVE：43499 与 98260 的阻塞点是**同一类**（页/slab 回收不到手），
但 98260 已经有 slab UAF 原语在前，43499 连"内容归我"这一步都还欠着。
所以**优先级不变：98260 仍是本机第一，43499 归入"研究级、不建议继续投入"**。
"""

with io.open(REVISIT, "a", encoding="utf-8", newline="\n") as f:
    f.write(R)
with io.open(ASSESS, "a", encoding="utf-8", newline="\n") as f:
    f.write(A)
print("appended", len(R), len(A))
