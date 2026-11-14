"""Append round-46: send-early and the reversed-fragment candidate, both negative."""
import io

DOC = r"work/cve-2026-43499-revisit.md"

NEW = """

## 28. 第 46 轮：把分配挪出关键窗口 + 分片几何反推，仍然不是我们的页

### 28.1 `GLK_SEND_EARLY`

`prepare_kernel_page()` 里"泄漏 → send"之间原本夹着 socketpair、64 KiB shaping
sendmsg、四次 `sched_yield`。这些全是大分配。现在（`GLK_SEND_EARLY=1`）把它们
整体提到 KernelSnitch 之前，泄漏之后只剩：页构造（纯内存）→ 关 memfd → send。

实测（`GLK_SEND_EARLY + GLK_FREE_ALL`，settle=0）：

```
free-all: released every spray mm, settling 0us
[spray] payload ready +742ms
prepare_kernel_page ok attempt=1 +743ms
```

崩溃点仍是假 cred 被别的路径先撞上（`lr : dubai_find_or_register_proc_entry_locked`），
`x0 = 0x7ff707be48`（用户地址），**不是 marker**。

### 28.2 分片几何反推

`SKB_DATA_DELTA=-0xE80`、`SKB_FRAG_BIAS=0` 说明 skb 数据是按 0xE80 大小切片的
（`PAGE_SIZE - skb_shared_info`）。若 page_frag 缓存从 32 KiB 块**尾部**向下切分，
第 i 片的内核地址是 `base + 0x8000 - (i+1)*0x1000`（按 4 KiB 对齐）或
`base + 0x7180 - i*0xE80`（紧凑）。于是 cred（缓冲 0x1080）分别落在
`base+0x6200` 与 `base+0x6500`。

两个都测了：`0x6200 → x0 = 0x643a17e9f0`、`0x6500 → 崩在
from_kuid_munged+0x7c（`lr : dubai_process_notifier`，读到一个半截 uid_map）`。
**都不是 marker。**

至此扫过的候选：`0x0`(模型外)、`0x200`、`0x1080`、`0xe80`、`0x6200`、`0x6500`，
并且 `GLK_PAGE_SCAN` 证明 `0x7d0` 不在我们缓冲里。**`base+K` 对任何合理解释都不是
我们的页** —— 这一结论已经足够硬。

### 28.3 现在的判断

KernelSnitch 泄漏的就是"跑 scan 的进程自己的 `mm_struct`"（§26 指纹），而它所在的
块在 send 前始终被活的 mm 占着。三处时序/几何尝试（settle、send-early、分片反推）
全部无效 ⇒ 这不是调参能解决的，**必须把"泄漏对象"换成"我们要放数据的那块"**。

两条候选（都需要新的泄漏面，不是调参）：

1. **让泄漏与数据同源**：先 mmap/填充后要回收的对象（页），再在**同一进程**里让
   KernelSnitch 读到"这个对象所在的块"，然后释放并立刻用 skb 拿回来。当前 KernelSnitch
   只能读 `current->mm`，因此这条路等于"给自己换个 mm"——不成立。
2. **换站**：`msg_msg` / `pipe_buffer`。内容天然由我们写，缺的只是地址；而
   KernelSnitch 已被证明能稳定泄漏**我们自己**的 `mm_struct`，所以可以做
   "地址已知的锚点 + 相对偏移"：把 msg_msg 分配在与 `mm_struct` 同块/同 slab 的
   邻近位置（需要先证实 slab 相邻性）。

### 28.4 结论不变但更硬

> 43499 在本机的能力是：**确定性触发 + 任意 8 字节"指针"写（值只能是可写地址）**。
> 它天生写不出 uid 0，因此必须借"站"。而站的前提（内容归我 + 地址可知）在本机的
> 两条现成机制里都不成立：镜像只读（L2b/fops 不可达）、KernelSnitch 只泄漏自己。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
