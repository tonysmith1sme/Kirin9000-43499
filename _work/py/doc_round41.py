"""Append the round-41 section to the 43499 revisit log (UTF-8 safe)."""
import io

DOC = r"work\cve-2026-43499-revisit.md"

NEW = """

## 23. 第 41 轮：**cred 偏移是错的、LSM 不是障碍、页地址才是**（2026-11-14 22:0x）

这一轮把"cred 换不进去"的假设全部推翻，并且改写了 L2b / kread 的收益判断。

### 23.1 用反汇编定死 `struct cred` 布局（不再猜）

```
__arm64_sys_getuid @0xf4354:
    mrs  x8, SP_EL0
    ldr  x8, [x8, #0x800]     ; task->cred
    ldr  x0, [x8, #0x88]      ; cred->user_ns
    ldr  w1, [x8, #0x4]       ; cred->uid
    bl   from_kuid_munged

security_cred_free @0x9b8ee4:
    ldr  x0, [x0, #0x78]      ; cred->security
```

`init_cred`（镜像 0x37048d0）字节佐证：

| cred 偏移 | 内容 | 依据 |
|---|---|---|
| 0x04 | uid | getuid 反汇编 |
| 0x14 | euid | getuid 反汇编（euid 版） |
| 0x30/0x38/0x40 | cap_permitted/effective/bset = 0x1ffffffffff | 镜像字节 |
| **0x78** | **security** | `security_cred_free` |
| **0x80** | user = &root_user (0x3703728) | 镜像字节 |
| **0x88** | **user_ns = &init_user_ns (0x3703510)** | 镜像字节 + getuid |
| **0x90** | group_info = &init_groups (0x3704978) | 镜像字节 |

⇒ 之前一直用的 `sec=0x68` **整体错位 0x10**：user_ns 被写进 security 槽，
`cred->user_ns` 保持 NULL，第一次 `getuid()` 就在 `from_kuid_munged` 里 oops。
pstore 记录（oops #1、#2）：

```
pc : from_kuid_munged+0x0/0xd0        ; ldr w8,[x0]  ← user_ns->uid_map.nr_extents
lr : __arm64_sys_getuid+0x1c/0x28
x8 : ffffff80dd2f1080                 ; cred = page+0x1080（我们写的 pc）
x1 : 0                                ; uid = 0（我们页里的 0）
x0 : 0x7d0                            ; cred->user_ns ← 错位后读到的值
```

### 23.2 LSM blob 不是障碍（推翻上一轮的结论）

`cred->security` 完全由我们决定：
* 它只需要是一个可读地址 —— 页内地址即可（`security_cred_free` 只在 cred 引用计数归零时才 deref）；
* `struct task_security_struct{ u32 osid; u32 sid; ... }` 的 **sid 由 us 给出**（`GLK_CRED_SID`），
  SID 0 才是"全拒"，SID 1 = `SECINITSID_KERNEL`；
* 因此"必须 kread 一次才能拿到合法 blob"这句话是**错的**，那一步不需要任何读原语。

### 23.3 迟到的 patch 从来没进过内核

`prepare_page()` 在 `prepare_skb_payload()` 返回后立刻 `sendmsg(iov=skb_buf())`，
而 route 里的 `patch_fake_cred()` 跑在这之后 —— 它只改用户态副本。
现在改为在页构造里用 **data_alias（direct-map 别名）** 直接写
`user_ns/user/group_info`（不需要 KASLR slide），`patch_fake_cred` 只在
`GLK_CRED_LATE` 下才动作。日志自证：

```
cred readback: ffffff8073ed9880 0000000000000000 ffffff8003d27000 ffffff8003704978 | uid=00000000 euid=00000000
```

### 23.4 真正的障碍：**页地址不是我们的页**

`GLK_TARGET_TASK_CRED` 会把 `pc` 写进 `task->cred`，这一点已经是**确证的**：
pstore 里三次都是 `x8 == pc`、`x1 == cred->uid`。问题在 `pc` 指向的字节。

几何（`GLK_PAGE_SCAN` 打印）：`delta=-3712 (-0xE80)`、`lock=0xE80`、`cred=0x1080`
⇒ 假 cred 的内核地址是 **`base+0x200`**，不是 `base+0x1080`。

但把 `GLK_CRED_UID=abc`（uid 写成 2748）当 oracle，`pc=base+0x200` 时内核读到：

```
pc : from_kuid_munged+0x0/0xd0
x8 : ffffff82e23b0200          ; = base+0x200 ✓ 目标地址对了
x1 : 0                         ; uid = 0，不是 0xabc  ⇒ 这些字节不是我们的页
x0 : 0000007fe3440bd8          ; cred->user_ns 是个用户态指针（两次开机都一样）
```

`pc=base+0x1080` 时同理（`x0 = 0x7d0`）。两种偏移都不是我们的数据，而且
`GLK_PAGE_SCAN` 在整个 64 KiB 缓冲区里 **搜不到 0x7d0**（`hits=0`）
⇒ 内核读到的页与 `skb_buf()` 无关。

结论：**KernelSnitch 的 `mm_struct` 泄漏 & `~0x7fff` 给出的 `base`，在这台机上
没有落到 skb 数据页上。** 整条链之所以还能"成功"，是因为 `!child` 臂只需要
`pc` 是一个**可写地址**（`*T = pc`），并不校验 `pc` 指向谁 —— 这一点和 §22.14
的干净差分完全自洽。

### 23.5 由此重估 L2b 与 kread

| 路线 | 还缺什么 | 代价 | 备注 |
|---|---|---|---|
| **L2b（`misc.fops` 站）** | 镜像符号可写 | **不可达** | 本机构建整幅镜像映射只读（`.data`/`.bss`/`empty_zero_page` 全部 "write to read-only memory"），`.data.rel.ro` 更不可能；而且它同样需要"页地址可信"这个 §23.4 的前置 |
| **kread** | 可信页地址 + 一个能把内核字节搬到用户态的 fops/seq 槽 | 高（新原语，多天） | 它的第一步就是 §23.4，等于把同一条硬骨头再啃一遍，只是上面多叠一层 |
| **cred 换用（本轮路线）** | **只剩 §23.4** | 低（一个地址语义问题） | LSM 已不是障碍（§23.2），偏移已定死（§23.1），写入目标已确证（§23.4） |

⇒ **收益顺序：先解决"页地址"这一个问题，它同时是 cred 兑现和 kread 的地基；
L2b 在这台设备上是 0 收益（不是难，是不可达）。**

### 23.6 下一步（按代价排序）

1. **验证页地址语义**：把 `*(pc+8) = T` 的副作用（把 `T` 写进页内）与
   `recv(reclaim_sv[1])` 读回结合 —— 若读回的缓冲区里出现 `T`，页就在 `base`
   附近，偏移可标定；若读回为空（§22 里 `received=0`），说明 skb 已被回收，
   必须换一个"可回读"的持有者（pipe_buffer / `msg_msg`）。
2. **换泄漏源**：KernelSnitch 目前只落 `mm_struct`；把它扩到 `sk_buff` /
   `pipe_buffer` 的 slab，直接拿到**持有我们数据**的对象地址。
3. 页地址一旦可信，cred 一条命令就能兑现（`GLK_CRED_FAKE=78 GLK_CRED_UID=0
   GLK_PARENT_PAGE_OFF=200 GLK_TARGET_TASK_CRED=1`）。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW), "chars")
