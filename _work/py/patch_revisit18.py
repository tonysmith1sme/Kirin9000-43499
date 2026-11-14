p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
---

## 18. 第 21 轮：**sigreturn 盖章路线打通了第一半**

### 18.1 实现的东西

新增 `support/sigreturn_stamp.{h,cpp}`：

* 手工构造 `rt_sigframe`（`uc_mcontext.__reserved` 里放 `FPSIMD_MAGIC` 的
  `fpsimd_context`，`size = sizeof(fp_head)`，末尾 `END_MAGIC` 终止 TLV 链）；
* `pc` 指向 `resume_trampoline`（内部 `siglongjmp` 回到用户态）、`sp` 指向一块
  专用 128 KB 栈、`pstate=0`（EL0t）⇒ 线程能活着回来；
* 载荷 = `vregs[32]` = 64 个 8 字节字，内核在 `restore_sigframe()` 里把
  `0x210` 字节 **一次性拷到内核栈上的局部变量**。

Route 侧加了 `GLK_SIGRETURN`（插入到 pselect 之前，不动原路径），
`GLK_SIGRETURN_POISON`（全字毒化）与 `GLK_SIGRETURN_FILL_LOCK`（全字 = 页内锁）。

### 18.2 判定实验（决定性）

| 配置 | 结果 | 含义 |
|---|---|---|
| `GLK_NO_STAMP=1`（完全不打戳） | **SURVIVED** | 基线：链不会自己走到有害状态 |
| `GLK_NO_STAMP=1 GLK_SIGRETURN=1 GLK_SIGRETURN_FILL_LOCK=1` | **DIED** | 载荷改变了内核行为 |

第二次的 oops 不是内存 fault，而是：

```
watchdog: BUG: soft lockup - CPU#n stuck for 13s!
queued_spin_lock_slowpath+0x18c ← do_futex+0xa3c ← __arm64_sys_futex
```

⇒ 多核卡在 futex 的 spinlock 上 ⇒ **sigreturn 的 512 字节拷贝确实覆盖到了 waiter
所在的内核栈帧，而且内容被链真正消费了** ✓✓✓

（对比 pselect 路线：那条路只有 1/3~1/5 命中；sigreturn 是一次拷贝覆盖 0x210 字节，
命中几乎必然，差别只在"落到帧的哪个偏移"。）

### 18.3 下一步：确定 `vregs[i]` ↔ `waiter+0x??` 的映射

拷贝起点与帧起点的相对偏移固定但未知，用**二分**确定（每次一次运行）：

1. 一半填页锁、另一半填 0（0 会让 `waiter->lock = 0` ⇒ 在 `trylock` 处以 NULL
   fault 收场，与"卡死/其他"形态**可区分**）；
2. 观察到 NULL fault ⇒ 说明锁字段落在填 0 的那一半；否则落在另一半；
3. 重复 6 次即可把 `waiter->lock`（0x38）定位到单个字 ⇒ 由此反推
   `waiter+0x00/0x08/0x10/0x30/0x48` 对应的 vregs 下标；
4. 然后填入真正的形状（`pc=1`/`rb_right=R`/`rb_left=0`/`task`/`lock`/`prio`），
   走已验证的判据链：毒值必崩 → 合法存活 → `uinput_misc.fops` → `ioctl` 0→-ENOTTY。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '## 18. 第 21 轮' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted §18')
else:
    print('already')
