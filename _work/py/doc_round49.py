"""Append round-49: leak is a valid slab slot; ctx semantics fixed; page still foreign."""
import io

DOC = r"work/cve-2026-43499-revisit.md"

NEW = """

## 32. 第 49 轮：泄漏是合法槽位、ctx 语义也对齐了，但页仍然不是我们的

### 32.1 按 popsicle 语义改 ctx

它们的每个 mm 持有者都是 **clone → open(`/proc/pid/mem`) → 立刻 kill**，
mm 只被 memfd 引用，因此 `close(memfd)` 就是释放。我们原来把 `prepare_ctx` /
`spray_ctx` 的子进程暂停保活到 send 之后，那批 mm 在关键窗口里始终多一个 task 引用，
`close(memfd)` 释放不掉。已改为打开 fd 后立即 kill（并把后续 kill 置 0 防 ESRCH）。

### 32.2 泄漏合法性校验（popsicle 有，我们没有）

```
leak check: base=0xffffff8253828000 off=0x4740 slot=19/34 aligned=1
```

⇒ 泄漏值确实是 **slab 内对象对齐的 `mm_struct` 槽位**（34 个对象里第 19 个）。
也就是说 KernelSnitch 的行为和上游一致，问题不在"泄漏错对象"。

### 32.3 结果

```
[spray] payload ready send=0x8e80 delta=-3712 +880ms
prepare_kernel_page ok attempt=1 +880ms
→ from_kuid_munged（lr: dubai_find_or_register_proc_entry_locked）
  x1 = 0x7d0（uid 2000），x0 = 0x7fcb0686e8（用户地址）
```

`base+0x200` 仍不是我们的字节 ⇒ **skb 没有落到泄漏块上**（或落到后又被动过）。

### 32.4 现在只剩一件事需要验证

"关闭 memfd 之后、send 之前，那个块到底有没有变成空闲"。可用手段都试过了：
marker（否）、auxv 指纹（活 mm）、8 页扫描（否）、pipe 回收（否）。
剩下一个**不用新原语**的判定法：**同一次运行里做两次泄漏** ——
第一次拿到块基址，关闭 memfd 后再泄漏一次；若第二次仍落在同一块且槽位不同，
说明块已空闲但未被写坏；若第二次拿不到（或换块），说明释放/再分配发生了竞争。

这一条能直接区分"块没释放"和"块释放后被别人抢走"，而这两者的修法完全不同。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
