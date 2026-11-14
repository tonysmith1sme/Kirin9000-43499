p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
---

## 19. 对 Mate60Pro L3（sigreturn → fpsimd 512B → 伪造 waiter）的评估

### 19.1 与我们实测吻合的部分

| 参照 L3 要点 | 我们的实测 | 结论 |
|---|---|---|
| sigreturn 伪帧 → fpsimd 512B 拷贝区 → 伪造 waiter | 已实现并验证：不带打戳存活、带 fill-lock 载荷导致 futex spinlock 软锁死 ⇒ **拷贝确实铺到 waiter 栈帧并被消费** | **完全吻合** ✓ |
| `task = INIT_TASK` | 我们用 init_task **别名** ⇒ `try_to_wake_up` 读 `*(task+0x9d0)`=0 炸 | 必须用**带 slide 的镜像地址**；另需跳过 wake 的兜底（我们已有 `GLK_FAKE_TOP`） |
| `wake = prio = 120`，PI 梯度 +5/−10 | 我们固定 139（正常任务 120 ⇒ `rt_mutex_waiter_equal` 为假 ✓） | 要点一致：**prio 必须与目标 task 不等**，否则链直接返回、什么都不做 |
| `lock = 零页` | 见 19.2 | **我们还没用上，应该用** |

### 19.2 `lock = 零页` 为什么重要（采纳）

本机 `empty_zero_page` 在镜像偏移 **`0x3d27000`**：页对齐、`.bss`、可写、
**永不释放**，且 `wait_lock`/`waiters.rb_root`/`rb_leftmost`/`owner` 天然全零。

这正好解决我们当前最脏的依赖：此前把 `lock` 与假表放在 **skb payload 页**里，
而那个页在 socket 关闭时被释放 ⇒ 指针悬垂、跨运行不稳定。
参照用零页等于把"锁窗口"搬到**永久内存**上。

**实测遇到的坑**（两个都值得记）：

* 用未加 slide 的地址（`kImageTextBase+0x3d27000`）⇒ oops 里
  `x25 = ffffffc013d27000`，链在 `+0x5b8` 的入队走查里立刻炸 ⇒
  **必须用带 slide 的运行时地址**（`profile::init_task()` 本身不带 slide）；
* 改用 direct-map 别名后链**没有动作**（存活）⇒ 该别名没对应真正的零页 ⇒
  地址换算仍需修正（这是 zero-page 方案现在唯一的堵点）。

### 19.3 参照给出的另外两个"我们还没用"的点

1. **假表必须放在持久内核内存**：参照的 `misc.fops → ashmem 假表`，假表若在我们
   skb 页里，socket 一关就没了 ⇒ 必须用我们"每次 8 字节写"的能力在 `.bss`
   **分多次拼出**假 `file_operations`（`.owner/.read/.write/...` 各一次），
   这也解释了参照 L2' 之后为什么还有"布荷 fd_set"一步。
2. **消费者域**：参照的 ashmem 假表是在 App 域（`untrusted_app` 允许 ashmem）里
   `open` 的；我们 shell 域被 SELinux 拒 ⇒ 要么走 App 通道，
   要么改用 `/dev/uinput`（我们已验证可开 ✓）。

### 19.4 一句话结论

**参考价值高**：机制层面与我们实测完全吻合（512B 拷贝 + 伪造 waiter），
并补上三个我们缺的关键点——**零页 lock（永久窗口）**、**持久假表（分多次写 .bss）**、
**prio 必须不等**。目前 zero-page 方案只差"带 slide 的零页地址"这一处换算。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '## 19. 对 Mate60Pro L3' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted §19')
else:
    print('already')
