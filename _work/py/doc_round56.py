"""Append round-56: extra holders created post-leak; crash site moves to SELinux."""
import io

DOC = r"work/cve-2026-43499-revisit.md"

NEW = """

## 39. 第 56 轮：泄漏后追加 mm 持有者（不改布局），崩溃点移到 SELinux

### 39.1 思路

抬 `prepare_ctx` 会移动泄漏块的位置（布局敏感）。改成：**泄漏与 payload 构建完成之后**
再造一批 mm 持有者（`GLK_EXTRA_SLABS`），只增加"空 slab 数量"，不移动泄漏块；
释放时与其它 ctx 一起关，逼 `min_partial` 之外的 slab 还给 buddy。

### 39.2 实测

```
leak check: base=0xffffff8137938000 off=0 slot=0/34 aligned=1
extra slabs: 544 holders created
```

崩溃点变了（第一次走到 LSM）：

```
pc : selinux_file_permission+0x5c/0x1ac
lr : rw_verify_area+0xa0/0x15c
x0 : ffffff8142803cc0        ← cred 指针（内核地址）
x8 : 0
```

含义：**假的 `cred` 已经装上、进程真的拿它去做文件写检查了**，`selinux_file_permission`
去读 `cred->security`（我们写的是"页内 blob 地址"）时踩到垃圾 —— 也就是说
`task->cred` 指向的那块内存仍不是我们的 payload。

这是比之前更靠后的一次失败（之前崩在 `getuid` / 华为 dubai 路径），说明
"换 cred" 这条链本身已经是通的，**唯一不成立的就是页归属**。

### 39.3 台的最终状态（本轮收口）

| 环节 | 证据 |
|---|---|
| 触发 / 盖章 / 8 字节指针写 | ✅ 多轮复现 |
| `task->cred = pc`，进程按它运行 | ✅ 四次 `x8 == pc`；本轮已走到 `selinux_file_permission` |
| `cred` 布局（security 0x78 / user_ns 0x88 / user 0x80 / groups 0x90） | ✅ 反汇编 + 镜像字节 |
| LSM blob 与 sid 自选 | ✅ 页内 blob、`GLK_CRED_SID` |
| skb 分片 = order-3、send = 0x8E80 | ✅ 静态反汇编 + 运行时 send 返回值 |
| ctx 几何（pre=33/post=34，childs==memfds） | ✅ |
| 泄漏是合法槽位 | ✅ `slot=k/34 aligned=1` |
| **被释放的 slab 回到 buddy 并被 send 取走** | ❌ **唯一未成立的一环** |

### 39.4 结论

43499 在本机已经做到"**能把任意进程的 `cred` 指针换成我们指定的地址，进程会真的拿它
去跑 LSM 检查**"。差的只是让那个地址上的字节归我们。这一环已经被证明是
**SLUB 的 slab 回收/再分配问题**，与 CVE 本身无关，需要按 `min_partial`、cache 的
partial 列表与 send 的分配时序做联调；每次冷启约 90 秒一票，且抬持有者数量会改变
payload 落点，必须与落点对齐一起调。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
