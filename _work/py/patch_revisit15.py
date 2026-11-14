p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
---

## 15. 第 8 轮：**更正 §13/§14 的一个根本错误**（2026-11-14 14:2x）

### 15.1 两趟盖章的推导是错的

`global_word = shift + waiter_word`，每个 fd_set 只有 `words_per_set = 5` 个字。
关键在于：**三个 fd_set 在内核栈上的拷贝位置是固定的**（由 `core_sys_select` 的
栈布局决定），`shift` 只改变"哪个 waiter 字被塞进哪个物理槽"，**不能移动窗口**。

由日志实测（`shift=4` 时 `ex2=task(0x30)`、`ex3=lock(0x38)`）：

```
ex[i] ↔ waiter + 0x20 + 8i     # 固定，与 shift 无关
```

⇒ `ex` 窗口永远是 `0x20..0x40`。`shift=8` 的"第二趟"只是把
`tree_pc/tree_right/tree_left` 的**值**写进 `waiter+0x20/0x28/0x30`
（= `pi_right/pi_left/task`）✗ —— 把 `pi_tree` 和 `task` 字段写坏了。

### 15.2 由此重新解释之前所有的"证据"

| 之前的结论 | 更正 |
|---|---|
| "§13.4-A 毒值 ⇒ fault ⇒ 擦除作用到 tree_entry" | **错**。毒值被第二趟写进了 **`pi_tree`** 字段，fault 来自 `rt_mutex_dequeue_pi()`（chain [11] / `task_blocks_on_rt_mutex`）那条 `rb_erase_cached(&waiter->pi_tree_entry, &task->pi_waiters)` |
| "§14.2 六个锚点 SURVIVED = 可用锚点" | **无效**。那些运行里 `tree_entry` 仍然是内核回滚时留下的 `RB_CLEAR_NODE`（`RB_EMPTY_NODE` 为真）⇒ `rt_mutex_dequeue()` 直接 return ⇒ **没有写**，存活只说明"链跑完没崩" |
| "§14.5 锚点空间穷尽" | 结论的前提不成立，需在真正能写到 `tree_entry` 之后重做 |

### 15.3 `!child` 臂的实测（本轮新增，仍然有效）

新增 `GLK_ARM_CHILD`（`tree = {pc = P, rb_right = 0, rb_left = T}`，
`P = payload_base+0xE00`，`GLK_TARGET_OFF/RAW` 指定 T）：

* 非映射目标（`GLK_TARGET_RAW=dead000000002000`）+ `GLK_LOCK_ZERO=1`
  ⇒ **DIED**（fault）⇒ 说明 `__rb_erase_augmented()` 走到了
  `tmp->__rb_parent_color = pc` 这一步 —— 但注意：这里的 `tmp` 是
  `node->rb_left`，而 `rb_left` 同样是**被第二趟写进 `ex[2]`（waiter+0x30 = task）**
  的值 ✗ ⇒ 也就是说这次 fault 更可能是 `task` 字段被写坏后链在别处炸的。
* 用已证可写的锚点（`36f6aa8`）做目标 ⇒ 同样 DIED。
* 设备日志显示解析值全部正确（`pc=base+0xE00, target=alias(0x36f6aa8),
  lock=0x3d2e808, prio=139`）⇒ 参数没问题，**问题在物理窗口**。

### 15.4 结论与唯一正确的下一步

**结论**：`rt_mutex_waiter.tree_entry`（`0x00..0x10`）在当前 pselect 调用深度下
**物理不可达**；能写到的是 `0x20..0x40`（`pi_right/pi_left/task/lock/major_prio`）。
`rt_mutex_dequeue()` 因为 `RB_EMPTY_NODE` 直接返回 ⇒ 那条"擦除→任意写"的路
**至今没有被真正触发过**。

**下一步（唯一正确方向）**：改变 pselect 的**内核栈深度**，让 fd_set 拷贝区
下移 0x20 字节，从而覆盖 `waiter+0x00..0x10`。可行手段：
1. 在 pselect 调用点外包一层带 **`0x20` 字节栈局部变量**的函数（编译器会让
   `pselect` 的栈帧整体下移）——最简单，一次编译就能验证；
2. 改 `PSELECT_ROUTE_NFDS`，让 `words_per_set` 变化，从而改变拷入的字节数，
   间接改变窗口落点；
3. 换 syscall（参照流程的 `sigreturn`/fpsimd，512 B 连续拷贝，窗口可控性最好）。

验证判据（顺序执行，每步一次冷重启）：
* 用 `GLK_ARM_CHILD` + 非映射 `GLK_TARGET_RAW` ⇒ **必须 fault**（证明 `tree_entry` 真的被写在 `rb_left` 上）；
* 然后 `GLK_TARGET_OFF=36f6aa8` + 合法 `pc` ⇒ 存活；
* 再 `GLK_TARGET_OFF=<uinput_misc.fops>` ⇒ `open("/dev/uinput")` 后
  `ioctl(UI_SET_EVBIT)` 从 `0` 变 `-ENOTTY` ⇒ **L2b 落地**。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '## 15. 第 8 轮' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted §15')
else:
    print('already')
