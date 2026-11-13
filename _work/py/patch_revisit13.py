p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
---

## 13. 第 6 轮：**擦除真的执行了**（首个确定性证据）+ 目标约束定型

### 13.1 先纠正一个致命的假阴性

`GLK_CLEAR_PANIC=1`（`WriteMode::Zero`）**根本不走 PI 路由**：日志里
`grep -c 'route setup'` = 0。所以 §12.3 里那"34 轮稳定"是**没跑路由的稳定**，
不能用来证明任何形状。**只有 `WriteMode::Credential`（mode 2）才会真的跑路由。**

### 13.2 真正的失败根因：盖章几何盖不到 `tree_entry`

由日志反推（`shift=4`、`ex2=task(0x30)`、`ex3=lock(0x38)`）：

```
ex[i] ↔ waiter + 0x20 + 8i      # 只有 5 个字 / 每个 fd_set，三个 set 各自独立的栈缓冲
```

⇒ `shift=4` 只能盖章 `waiter+0x20..0x40`（pi_right/pi_left/task/lock/major_prio），
**`tree_entry`(0x00..0x10) 与 `pi_tree_entry`(0x18) 完全没被写**。
`rt_mutex_dequeue()` 第一行 `if (RB_EMPTY_NODE(&waiter->tree_entry)) return;`
读到的是内核回滚时 `RB_CLEAR_NODE()` 留下的 `&node` ⇒ **直接 return，
擦除从未发生** ⇒ 没有写、没有 fault、`route failed` 15 连。

### 13.3 修法：两趟 pselect（已实现并上机）

`global_word = shift + waiter_word`，`waiter_word = 2 + byte_off/8`，每 set 5 字。
于是按需换 shift 分两趟：

| 趟 | shift | 覆盖 |
|---|---|---|
| 1（原有） | 4 | `waiter+0x20..0x40`：pi_right, pi_left, task, lock, major_prio |
| 2（新增 `GLK_TWO_PASS`） | 8 | `waiter+0x00..0x20`：tree.pc, tree.rb_right, tree.rb_left, pi_tree.pc, pi_tree.rb_right |

两趟同一个调用深度 ⇒ 同一个栈帧，互补拼出完整 waiter。
实现：`pselect_waiter_shift()` 支持 `GLK_SHIFT` 覆盖；`execute()` 在第一趟后重建
fd_sets 再打一次 pselect。

### 13.4 上机结果

**A. 毒值 + 干净 lock（零窗口）⇒ 必然 fault，实测重启** ✅

```
pselect pass2 shift=8 tree_pc=1 tree_right=dead000000001000 tree_left=0
⇒ 设备重启（新 boot_id）
```
含义：`RB_EMPTY` 为假 ⇒ `rt_mutex_dequeue()` 执行 ⇒ `!tmp` 臂
`child->__rb_parent_color = pc` 写向 `R=0xdead…` ⇒ fault。
**这是"擦除作用到我们的伪造节点"的确定性证据**（之前所有轮次都没有）。

**B. 非毒值 + 干净 lock ⇒ 15 轮全部 `clean=1/1`、不重启** ✅

```
pselect pass2 shift=8 tree_pc=1 tree_right=ffffff82440b0100 tree_left=0
setup=15 done=30 fail=0 ok=0
```

**C. 毒值 + `lock = ashmem_misc.fops - 8` ⇒ 不 fault（无事发生）**

⇒ `raw_spin_trylock(&lock->wait_lock)` 读的是 `misc.name` 指针（非 0）⇒ 链在
`retry` 里自旋，压根没到 `[7]`。

### 13.5 目标约束（本轮定型，这是现在的唯一门槛）

因为写地址恒等于 `lock + 8`，要写到 T 就必须让 T 同时满足（运行时）：

1. `*(u32*)(T-8) == 0` —— `rt_mutex.wait_lock`，`raw_spin_trylock()` 读它；
2. `*(u64*)(T+8) == 0` —— `waiters.rb_leftmost`，`rt_mutex_top_waiter()` 读它
   （非 0 会撞 `BUG_ON(w->lock != lock)`）；
3. `*(u64*)(T+0x10) == 0` —— `owner`，`[9]` 的早退判据。

已排除：`ashmem_misc.fops`（前面是 `name` 指针）、`sysctl_bootid`
（前面是 `add_input_randomness.last_value`）、`netdev_max_backlog`（`+8` 是
`ptype_all` 自指 list_head）。

**新扫出的可用面**：在 `kernel_Image` 里按名字筛 `.data`，同时满足上面三条且
名字含 `fops/ops/hook/cred/selinux/cap/...` 的有 **517 个**，全部是
`*_ops` 之类的**函数表**（如 `shmem_aops`、`bpf_map_iops`、`empty_aops`…）。
⇒ 参照流程的 L2b 仍然成立，只是"落点"要从 `misc.fops` 换成一个
**邻域干净、且表项可被同签名真函数替换**的 ops 表（CFI 在，必须同签名）。

### 13.6 下一步（已明确，不再是未知）

1. 从 517 个候选里挑一个**可触发**的 ops 表（例如某个 `*_aops` 的
   `readpage`/`writepage`，或 `*_iops` 的 `getattr`），配一个**同签名**的真函数
   （如 `configfs_read`/`configfs_write_bin` 的等价物），填进同一个 payload 页；
2. 用 `GLK_TWO_PASS` 把该表项的指针改成"我们页里那张表的地址"；
3. 触发该路径 ⇒ 得到 kread/kwrite 台 ⇒ 之后 HKIP `cap_effective` → `setuid(0)`
   → 改 `cred->security` SID → su 网关。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '## 13. 第 6 轮' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted §13')
else:
    print('already')
