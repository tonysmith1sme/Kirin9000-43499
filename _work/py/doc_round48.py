"""Append round-48: the reclaim send size was wrong (0x10000 vs 0x8E80)."""
import io

DOC = r"work/cve-2026-43499-revisit.md"

NEW = """

## 31. 第 48 轮：对照 `popsicle` 端口，抓到一个**真的几何 bug**（send 长度）

读了两份公开实现：
`x-spy/CVE-2026-43499-popsicle`（小米 17 Pro Max，A16 / 6.12.23，README 里
`context=u:r:kernel:s0`，说明它最后确实落在 kernel 域 —— 和我们 `sid=1` 的思路一致）
的 `source/src/{util.c,common.h,pipe.c}`，以及工作区里的上游 IonStack。

### 31.1 差异表

| 项 | popsicle 端口 | 我们（改前） |
|---|---|---|
| `SKB_DATA_DELTA` | `-0xE80` | `-0xE80` ✅ |
| **回收 send 长度** | **`SKB_RECLAIM_SIZE = ORDER3_SIZE - SKB_DATA_DELTA = 0x8E80`** | **`SKB_SEND_SIZE = 0x10000`** ❌ |
| `LOCK_OFF / W0_OFF / FAKE_TASK_OFF` | 0x1350 / 0x2220 / 0x3200 | 0xE80 / 0x1180 / …（各自自洽） |
| 泄漏合法性校验 | `slab_off % MM_STRUCT_SZ == 0 && slot < objs_per_slab` 否则重试 | 无 |
| `MM_STRUCT_SZ / MM_ORDER / KSNITCH_COLLISIONS` | 0x500 / 3 / 4 | 同量级 |

`_Static_assert(SKB_RECLAIM_SIZE == 0x8e80)` 说明这不是随手写的数：
`payload_base = base - 0xE80`，所以缓冲区 0 字节落在块基址前 0xE80；发 **0x8E80**
正好覆盖一整个 32 KiB 块 `[base-0xE80, base+0x8000)`。我们发 0x10000 会让 skb
跨两个块，页分配器给的第二块才是"我们以为的那块"——几何从一开始就是错的。

### 31.2 修复与实测

`kernel::SKB_RECLAIM_SIZE = ORDER3_SIZE + (-SKB_DATA_DELTA) = 0x8E80`，
两处 `iovec.iov_len` 改用它（shaping 与 reclaim 同长，与上游一致）。日志自证：

```
[spray] payload ready send=0x8e80 delta=-3712 +790ms
prepare_kernel_page ok attempt=1 +809ms
```

（中间还有一次自己写错符号：先写成 `ORDER3_SIZE - (-delta) = 0x7180`，实测
`send=0x7180`，随后改正为 `+`。）

判据仍不成立：panic 在 `from_kuid_munged`（`lr: dubai_find_or_register_proc_entry_locked`），
`x1 = 0x7d0`（uid 2000）、`x0 = 0x7fe87fb2e8`（用户地址）⇒ `base+0x200` 处仍不是我们的页。

### 31.3 由对照推出的下一处必须改的地方

popsicle 的 ctx 用法与我们不同，而这条正是"整块释放"的关键：

* 它们用 `clone_memfd()`：**clone → open `/proc/pid/mem` → 立刻 kill**，mm 只由
  memfd 持有，所以 `close(memfd)` 就等于释放该 mm；
* 我们的 `prepare_ctx` 是"clone 一堆子进程、一直暂停保活"，到 send 之后才 kill，
  于是这批 mm 在关键窗口里**始终有 task 引用**，`close(memfd)` 释放不掉；
* 它们的配对是 `pre_ctx = objs-1`，紧接着 `leak_child`，再 `post_ctx = objs`
  —— 泄漏子进程与 `pre_ctx` 落在**同一个 slab**，把 `pre_ctx` 全关掉 + 关 leak fd
  正好凑满一整块。

⇒ 下一轮：把 `prepare_ctx`（以及 `spray_ctx`）改成 `clone_memfd()` 语义、
按 `pre_ctx(objs-1) → leak → post_ctx(objs)` 的顺序重排，并加上泄漏合法性校验
（`slab_off % MM_STRUCT_SZ`）。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
