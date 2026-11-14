"""Append round-51: the ctx arrays had mismatched sizes, which broke the slab pairing."""
import io

DOC = r"work/cve-2026-43499-revisit.md"

NEW = """

## 34. 第 51 轮：**`childs` 与 `memfds` 长度不一致**——"一整块都是我们"从来没成立

### 34.1 真 bug

```c
#define SPRAY_SCALE(n) (((n) / GHOSTLOCK_SPRAY_SCALE) ? ((n) / GHOSTLOCK_SPRAY_SCALE) : 1)

prepare_ctx.childs.assign(SPRAY_SCALE(8 * mm_objs_per_slab), 0);   // 8*34/8 = 34
prepare_ctx.memfds.assign(8 * mm_objs_per_slab, 0);                // 272
```

`SPRAY_SCALE` 只作用在 `childs` 上，`memfds` 仍是原尺寸。于是一个 34 长的数组配一个
272 长的数组；spawn 循环只跑 34 次（其余 memfd 槽是 0），后面的 close/kill 循环按 272
跑，会把 fd 0 关 238 次。更要命的是 `pre`/`post`：

```
pre  = SPRAY_SCALE(33) = 4      （本应 33）
post = SPRAY_SCALE(34) = 4      （本应 34）
```

也就是说"用 `pre(objs-1) + leak_child` 精确占满一整块"这个前提**从来没有成立过** ——
和 §33 观察到的"块里始终有别人家的 `mm_struct`"完全吻合。

### 34.2 修复与实测

四个 ctx 恢复成上游几何（`childs` 与 `memfds` 同长）：

```
ctx geometry: objs/slab=34 prepare=272 spray=204 pre=33 post=34
leak check:   base=0xffffff823fe90000 off=0x5640 slot=23/34 aligned=1
second leak:  0xffffff82623492c0 base=0xffffff8262348000
              (first base=0xffffff823fe90000) slot=5 same_block=0   ← 变了！
```

对比 §33：修复前双泄漏 **same_block=1**（同块、不同槽），修复后 **same_block=0**
（换块）⇒ **泄漏块在释放后确实离开了原处**，这是几何第一次真正对齐的证据。

但判据仍未通过：panic 仍在 `from_kuid_munged+0x7c`（`lr: dubai_process_notifier`），
说明 fake cred 的 `user_ns` 仍是垃圾 —— **skb 还是没落在泄漏块上**（块自由了，
但这一轮的 send 拿到了别的空闲块）。

### 34.3 下一步（只剩"让 send 拿对块"这一件事）

块已经能自由了，剩下是**顺序与 LIFO**：谁最后被释放，buddy 就把谁先给出去。

1. 现在的释放顺序是 `pre → post(除最后一个) → spray(每块一个) → leak_memfd`，
   而 `prepare_ctx`(8 块) 要到 send **之后**才关；把它也提前（`GLK_FREE_ALL` 已经能
   做到），并确认"最后释放的是泄漏块所在 slab"；
2. 若仍不中，就改成"释放后立刻 send，再释放其余"的分段顺序；
3. 判据仍是 marker（`x0 == 0x474c4b4d41524b31`），一次冷启一票。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
