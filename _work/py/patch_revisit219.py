p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 21.9 第 30 轮：页内端到端验证（不依赖 slide）+ 一个关键矛盾

新增两个能力：

* `GLK_TARGET_PAGE_OFF=<hex>`：把 `!child` 臂的目标设成 `payload_base + off`
  （**不依赖任何 slide**，用我们唯一 100% 确定的内核地址）；
* `GLK_VERIFY_PAGE=1` + `support::dump_payload_windows()`：链跑完后**从用户态读回
  同一页**的字节（`0xE40/0xE50/0xE58/0xE60/0xE68/0xE70/0xE78/0xF00`），
  用来验证写是否真的落到指定地址。

实测（目标 `base+0xE60`，写入值应为 `pc = base+0xF00`）：

```
arm_child pc=ffffff8270860f00 target=ffffff8270860e60 base=ffffff8270860000
page-after e50=ffffff8026d3db80 e58=ffffff8270860e00 e60=0000000000000000
           e68=000000000000008c f00=0000000000000000
```

* `e58 = base+0xE00`、`e50 = <真实 owner task>`、`e68 = 0x8c` ⇒ **页内容与构建一致** ✓
  （假顶层 waiter 的字段都在）；
* **但 `e60 = 0`** ⇒ 目标位置没有被写 ⇒ 这一次 `*(u64*)T = pc` **没有执行** ✗

⇒ 与"毒值目标必 DIED"**矛盾**：那次确实是"写向毒值地址 ⇒ fault"，说明 store 曾执行。
两种可能：

1. `GLK_DRIVE` 下链在**消费者线程**里跑，它的入口/waiter 与我们盖的帧不是同一个对象 ⇒
   有时命中（毒值那次）、有时链在 [7] 之前就返回（本次）；
2. 盖章窗口与 `GLK_DRIVE` 的配合需要**再对齐一次**（例如让 drive 的
   `futex_lock_pi` 与 pselect 的阻塞区间严格重叠，和之前给 `sched_setattr` 做的一样）。

**下一步（明确）**：把 `GLK_RELEASE_PIPE` 的握手同样接到 `GLK_DRIVE` 那条调用上，
并用本轮的页内回执（`GLK_VERIFY_PAGE` + `GLK_TARGET_PAGE_OFF=E60`）作为**唯一判据**，
直到 `e60 == pc`；那一步成功即等于"写语义端到端闭环"，之后才有资格谈 L2b 与 slide。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 21.9' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 21.9')
else:
    print('already')
