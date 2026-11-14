p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
---

## 22. 第 34 轮：**perf slide 投票成功**，但打到的 .data 目标都是只读

### 22.1 内嵌符号表后，投票出结果了

把 5.10.43 的 **75,680 个 text 区符号起始偏移**生成成
`route/kallsyms_text_offsets.h`（编译后 ≈300 KB），投票改成：

> 对每个采样 IP，遍历全部函数起始，`slide = (ip - base) - off` 只保留 **2 MiB 对齐**的值，
> 再按出现次数投票。

实测：`candidates=2, best=10 votes, slide=0x2fb9600000`（2 MiB 对齐 ✓），
下一次运行 `slide=0x2fb9600000` 与目标 `kImageTextBase+slide+off` 一路贯通。

### 22.2 写确实抵达了目标地址 —— 用 oops 直接看到

两次不同目标的 oops：

```
write to read-only memory at ffffffefcd4eac44      ← target = base+slide+0x3eeac44 ✓
write to read-only memory at ffffffe70357f4a8      ← target = base+slide+0x3b7f4a8 ✓
pc : rb_erase+0x8c                                  ← 擦除路径（我们的 store）
```

⇒ 低 21 位与请求的 offset 完全一致 ⇒ **地址换算链（slide + off）是自洽的**，
且 store 确实发生在 `rb_erase` 里 ✓

### 22.3 新问题：这两处都报"只读"

* `sysctl_bootid`（0x3eeac44）
* `uinput_misc.fops`（0x3b7f4a8，`miscdevice` 结构）
* 以及 `pid_max`（0x3704648）—— 同样报只读

三种解释：

1. 这些位置在本机确实被标成 **RO**（`.data.rel.ro` / `ro_after_init`），
   参照设备（Mate60Pro）能写 `misc.fops` 是**不同 build 的段布局**；
2. 我们的 **slide 仍差 2 MiB 的整数倍** —— 低 21 位任何 slide 都不变，
   所以 oops 地址无法排除这一点；偏移到 `.rodata` 就会报只读 ✓；
3. 两者兼有。

### 22.4 决定性的下一步（二选一，都很快）

1. **判定 slide 是否正确**：把目标设成 `.rodata` 里的一个已知符号
   （例如 `__tpstrtab_*` 区，`0x326xxxx`）—— 若报"只读"，再把目标设成
   **`empty_zero_page`（0x3d27000，`.bss` 起点附近，必然 RW）**：
   * 若 `empty_zero_page` 也报只读 ⇒ slide 错了（差 2 MiB 倍数）⇒ 用
     `GLK_SLIDE_ADJ` 扫 ±k 即可标定（现在已经有 `GLK_SLIDE_ADJ` 旋钮）；
   * 若 `empty_zero_page` **不报错**（存活）⇒ slide 正确，问题只是"那些符号在本机是 RO"，
     那就改为寻找**可写的落点**（例如 .bss 里的指针表、或堆对象）。
2. 直接扫 `GLK_SLIDE_ADJ = ±1..±3` 打 `sysctl_bootid`，一次一条，直到不再 panic ⇒
   找到真 slide（最多 6 次运行）。

### 22.5 一句话

**写 + slide 都已贯通，现在只剩"目标是否可写"这一个二值问题**；
用 `empty_zero_page` 与 `GLK_SLIDE_ADJ` 两步即可判定是"slide 差 2 MiB"还是"符号本身 RO"。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '## 22. 第 34 轮' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted §22')
else:
    print('already')
