p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
---

## 16. 第 12 轮：**恢复内核日志**（本轮最重要的成果）+ oops 现场分析

### 16.1 pstore 可读！

之前"观测面全封"的结论**是错的**：`ls /sys/fs/pstore` 被拒，但**文件本身可读**：

```
/sys/fs/pstore/console-ramoops-0   -> open OK（524276 字节，uid 2000 可读）
```

里面是**上一次 panic 的完整内核日志**（含华为 blackbox/rdr dump、寄存器与内存转储）。

⇒ 43499 从此**有观测面**，可以按 panic → 读日志 → 定位 → 改 → 再跑的闭环推进。

### 16.2 第一次 oops 现场（clean 形状 + GLK_TASK_INIT 那次）

```
Unable to handle kernel write to read-only memory at virtual address ffffffde656e99ec
Internal error: Oops: 9600004f [#1] PREEMPT SMP
pc : rt_mutex_adjust_prio_chain+0x71c/0x16a4
lr : rt_mutex_adjust_prio_chain+0x65c/0x16a4
x21: 0000000000000001     ← 我们盖的 pc = 1  ✓ 说明盖章落地
x12: ffffff8003d2e908     ← 我们给的 R（"零窗口"）✓
x25: ffffff8003d2e808     ← 我们给的 lock（"零窗口"）✓
x19: ffffffde656e99c4     ← 被写对象（.rodata 的 tracepoint 字符串）
x9 : ffffffde656e99ec     ← 实际写地址 = x19+0x28
```

用两个独立锚点（`rt_mutex_adjust_prio_chain+0x71c`、`dfx_ipi_cpu_stop+0xec`）
反解出 slide = `0x1e52480000`（两者一致 ✓），于是

```
失败写地址 → 镜像偏移 0x32699ec = .rodata（tracepoint 字符串表）
```

### 16.3 真因：我选的 .bss "零窗口" 运行时并不是零

寄存器 dump 里附带的 `.bss` 内存内容直接暴露了这一点：

```
0x3d2e808: 00000001 00000000        ← wait_lock = 1（上一轮残留，没被解锁）
0x3d2e810: 03d2e908 ffffff80        ← waiters.rb_root = 上一轮写进去的 R
0x3d2e818: 00000000 00000000        ← rb_leftmost = 0 ✓
0x3d2e850..: 656e99a7 ffffffde …    ← **.rodata 指针**（别的变量在用这段内存）
```

⇒ `0x3d2e8xx` 段被内核其它变量占用 ⇒ `[T+8]/[T+0x10]`/邻居里有 `.rodata` 指针 ⇒
链把它当 rbtree 节点走 ⇒ 写只读页 ⇒ panic。

**所以"clean 形状也挂"不是形状的问题，是我给的窗口不是零。** §15 里所有
"同一形状一次存活一次挂"的现象由此得到统一解释。

### 16.4 修正后的正确配方（已实测）

把 **lock 和 R 都放进我们自己的 payload 页**（那页的内容我们控制、且已清零）：

```
GLK_CLEAN=1 GLK_OWNER_ZERO=1 GLK_CLEAN_SAFE_R=1
  lock = payload_base + LOCK_OFF   （页内，owner 被 GLK_OWNER_ZERO 清 0）
  R    = payload_base + 0xE00      （页尾未使用区，全零）
⇒ SURVIVED ✓（15 个 attempt 全程不崩）
```

而同一发在 `GLK_LOCK_ZERO=1`（用 .bss 窗口）时会崩 ⇒ 与 §16.3 一致。

### 16.5 现在可以做真正的闭环调试了

流程：`run_env.py <env>` → 若 DIED 则 `adb shell tail -c 400000
/sys/fs/pstore/console-ramoops-0` 读现场（`pc`/`x*`/` 内存 dump`）→ 按下面三点定位：

1. **`pc` 落在哪个函数**（kallsyms 反解，slide 用两个锚点交叉验证）；
2. **faulting address 的镜像偏移**（判断是 .rodata/.text/.data/heap）；
3. **寄存器里的指针**（是不是我们盖的值、是不是 payload 页 alias）。

下一步就用这个闭环去回答 `!child`（任意目标）臂为什么在 `pc=1`+毒值目标时**存活**
（按源码它应当执行 `*(u64*)T = pc` 并立刻 fault），以及在 `pc` 为指针时死在哪一条。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '## 16. 第 12 轮' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted §16')
else:
    print('already')
