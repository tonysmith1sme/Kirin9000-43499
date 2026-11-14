p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 21.6 第 29 轮：标定尝试（5 发全 DIED）与结论

给 `GLK_TARGET_IMAGE` 加了 `GLK_SLIDE_ADJ`（2 MiB 步进的调整量），以
`sysctl_bootid`（偏移 `0x3eeac44`，`boot_id` 可读）为可读回执做标定：

| k（×2 MiB） | 结果 |
|---|---|
| 0, +1, −1, +2, −2 | **全部 DIED** |

⇒ 这些地址都不可写/不可达 ⇒ **偏差不是 2 MiB 的整数倍**，
即 perf 推出来的 slide 与真实 text 映射差得更多（或采样 IP 属于另一个映射）。

### 21.7 现在的判断与可选路径

**已经稳的部分**：写原语本身（毒值必崩、良性存活、任意目标 store 执行）是
**确定性**的；缺的只是"内核镜像里某个符号的运行时地址"。

四条可选路径（按代价）：

1. **在崩溃现场读 slide**：我们已经有 pstore；只要在同一 boot 里制造一次
   *可回收* 的 oops（例如故意写只读页），从 `pc : [<...>]` 反解出 slide，
   **然后不要再崩** —— 但 oops ⇒ panic ⇒ 重启，slide 会重掷 ✗ 除非
   `panic_on_oops=0`（本机为 1）✗；
2. **用线性映射别名 + 物理偏移**：`base`（payload 页的运行时地址）给出它自己的物理页，
   若能从 `base` 反推 text 的物理基址（`phys_base + slide` 关系），即可直接算；
   需要知道本机镜像的加载物理地址（可从 `boot_id`/`dtb` 或上次 oops 的 `pgd` 推）✗ 未完成；
3. **继续改 perf 采样**：让采样只落在**一个已知函数的入口附近**（例如用
   `perf` 的 `PERF_SAMPLE_ADDR` + 特意的 syscall 序列），或对多个 IP 做"区间求交"
   而不是向下取整；
4. **换目标**：不写 `.data` 符号，改为写**我们已经知道运行时地址**的对象 ——
   即 payload 页自身/其邻域、或从 `base` 可推导的对象（例如 `base` 所在的
   `skb` 结构）。这条最有希望：**我们唯一 100% 确定的内核地址就是 `base`**
   以及它附近的页；配合 `!child` 臂可以在这个确定的邻域内做任意 8 字节写。

### 21.8 一句话

43499 的"写"已经完全可用（确定性、成对可控），**当前唯一的缺口是"某个内核符号的
运行时地址"**；在不 root、不可读 kallsyms 的条件下，这需要 `perf` 采样法被正确标定
（4 条路径见上）。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 21.6' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 21.6-21.8')
else:
    print('already')
