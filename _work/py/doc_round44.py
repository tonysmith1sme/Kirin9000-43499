"""Append round-44: fingerprint of the leaked mm_struct proves it is our own."""
import io

DOC = r"work\cve-2026-43499-revisit.md"

NEW = """

## 26. 第 44 轮：指纹证明泄漏到的是**我们自己的** `mm_struct`

### 26.1 同一块、同一份 auxv

`GLK_FREE_ALL`（把所有 spray mm 的 memfd 关掉、所有子进程杀掉，再 send）跑通后
仍然没有拿到 marker，`x8 = base+0x200`、`x0 = 0x7ffa2e76a8`。
把 `info` 那 64 字节 dump 出来：

```
X8: 0xffffff8809cd0180:
0180  6 → 0x1000            AT_PAGESZ
01a0  3 → 0x654a05e040      AT_PHDR
01c0  5 → 0xc ; 4 → 0x38    AT_PHNUM/AT_PHENT
01c0  7 → 0x70551ff000      AT_BASE
01e0  9 → 0x654a0d3ac0      AT_ENTRY
0200  0xb → 0xffffff8232595440 ; 0xc/0xd/0xe → 0x7d0 (uid/gid 2000)
0240  0x19 → 0x7ffa2e7698   AT_RANDOM
0260  0x1f → 0x7ffa2e9ff0   AT_EXECFN
```

`x0 = 0x7ffa2e76a8 = AT_RANDOM + 0x10` —— 内核读到的 `cred->user_ns`
正好是 `saved_auxv[AT_RANDOM]` 那个槽，所以这两次 dump 是同一块活着的
`mm_struct`。

### 26.2 为什么"杀光所有 spray"也没用

* `GLK_FREE_ALL` 已经把所有 `prepare/spray/pre/post` 的 memfd 关掉、子进程
  SIGKILL 掉，然后才 send；块内容**没变**（auxv 依旧完好）。
* 这说明这块 `mm_struct` 的所有者**不是那些子进程**，而是**跑 exploit 的这个进程
  自己**（同 uid 2000、同 PIE 装载形式、AT_RANDOM 指向我们自己的栈）。
* 也就是说 KernelSnitch 撞到的 futex 属于我们自己（witness/victim 的 futex 都在
  本进程里），于是泄漏出来的 `mm_struct` 天生不会被"杀子进程"释放。

⇒ **`base` 从一开始就是"我自己的 mm_struct 所在块"，永远不可能变成 skb 数据页。**
这解释了 §24 四个候选点、§25 的 auxv、以及"杀光也没用"三件事。

### 26.3 修法（明确、可判定）

泄漏必须来自一个**我们将要释放**的 `mm_struct`：

1. 让碰撞对象变成 spray 子进程：把产生 futex 的一方搬到子进程里（现在 witness 的
   PI futex 在父进程），或者
2. 泄漏后做**自检**：再泄漏一次，若两次给出同一个地址，说明撞到了自己 → 重试；
   释放之后再泄漏一次，地址必须变化，否则说明块没真正释放。

两者都只需要现有的 `snitch.scan()` 与 marker oracle，不需要新原语。

### 26.4 本轮代码

* `GLK_FREE_ALL`（+`GLK_FREE_SETTLE_US`）：send 之前释放全部 spray mm；
* 顺手修掉两处 `SYSCHK(close(EBADF))` 自杀点（free-all 之后重复 close）。
* 结论：free-all 本身正确执行（日志 `free-all: released every spray mm`），
  但**救不了错的泄漏**。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
