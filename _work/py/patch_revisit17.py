p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
---

## 17. 第 14 轮：按 1–3 步执行完毕 + 43499 价值评估

### 17.1 第 1 步（读现场）得到的关键事实

用 pstore 的 oops 把三类 fault 全部定位出来了（这是之前所有轮次缺的东西）：

| 现象 | oops 原文 | 含义 |
|---|---|---|
| 写 `.rodata` | `Unable to handle kernel write to read-only memory ... pc = rt_mutex_adjust_prio_chain+0x71c`，`x21 = 1`、`x12 = R`、`x25 = lock` | 盖章落地 ✓；但"零窗口"运行时被别的变量占用 ⇒ 链把 `.rodata` 指针当节点 |
| 不变量违例 | `kernel BUG at include/chipset_common/linux/rtmutex_common.h:64`（= `rt_mutex_top_waiter()` 的 `BUG_ON(w->lock != lock)`），`x8/x22 = 真实 pi_mutex` | 我们的伪节点**还在真实 lock 的 waiter 树里**，而我们把它的 `lock` 字段盖成了自己的页 ⇒ 不变量炸 |
| 链尾 NULL 解引用 | `Unable to handle kernel NULL pointer dereference at 0x0`，`pc = rt_mutex_adjust_prio_chain+0x1f8`，`lr = rt_mutex_adjust_pi+0x1e8`，`x24 = x25 = 0` | **不盖 `lock`** 时链跑得更远，在 `[9]` 之后（deboost/`rt_mutex_adjust_pi`）踩空 |

### 17.2 第 2 步（窗口）已修好并验证

新增页内窗口：`lock = payload_base + 0xE00`、`R = payload_base + 0xE80`
（`GLK_LOCK_PAGE_OFF`，与 `GLK_LOCK_BSS` / `GLK_LOCK_ASHMEM` 并存做 A/B）。

**验证**：`GLK_CLEAN + GLK_OWNER_ZERO + GLK_CLEAN_POISON`（毒值 R）
⇒ **DIED** ⇒ **擦除 + store 真的执行** ✓✓（本轮最重要的技术确认）

### 17.3 第 3 步（判据链）走到哪里

| 判据 | 结果 |
|---|---|
| 擦除执行（毒值 R ⇒ fault） | ✅ 通过 |
| 良性 R 下不崩 | ❌ 挂 —— 但原因是链尾（`[9]`–`[12]`），不是写本身 |
| 任意目标（`!child`）写 `uinput_misc.fops` | ❌ 挂 —— 同上，链尾先崩 |

⇒ **写原语在"执行层"已经成立；现在唯一不稳定的是链的尾部**：
盖 `lock` ⇒ 撞 `BUG_ON(w->lock != lock)`；不盖 `lock` ⇒ 链尾 NULL 解引用。
两者都发生在 `[9]` 之后（`rt_mutex_adjust_pi` / deboost 路径），也就是
`waiter->task`、真实 owner 的 `pi_waiters` 这些**必须自洽**的对象上。

### 17.4 43499 接下来的价值评估

**已经不需要猜的部分**（都是实测）：
触发器、盖章落点与几何、擦除与 store 的执行、页内可用窗口、`/dev/uinput` 可开、
`ioctl` 行为判据、92 个 fops 槽清单、pstore 日志闭环、hash 校验 + 冷重启协议。

**还差的两件事**（都已有明确的定位，不再是未知）：
1. **链尾自洽**：让 `[9]`–`[12]` 在我们的伪造节点上跑完。
   两个方向：(a) `waiter->task` 指向一个**真实、且其 `pi_waiters` 为空**的任务
   （`init_task` 试过：`try_to_wake_up` 无害，但 deboost 路径仍踩空）；
   (b) 把 `lock` 盖成真实 `pi_mutex` 的**副本**（我们自己页里造一个形状相同的
   rt_mutex，`owner` 指向真实 owner ⇒ `[10]` 拿到真 task ⇒ [11]/[12] 全在真对象上）；
2. 链尾过了以后：`!child` 臂 → `uinput_misc.fops` → `ioctl` 0→`-ENOTTY` = **L2b**，
   然后 HKIP `cap_effective` → `setuid(0)` → `cred->security` SID → su 网关。

**成本与概率**：
* 每次迭代 = 编译(~3 min) + 一次运行(~1 min) + 读 pstore(~10 s)，**已可观测、可收敛**；
* 链尾是 GhostLock 这类漏洞公认的难点（参照流程也是靠伪造 `fake_task` 硬顶），
  有日志之后成功率显著提高，但预计仍需 **5–15 次迭代**；
* 即便链尾通了，后面 L2b→L6 每一步都还有本机特有的未知（HKIP 字段、
  SELinux 域、su 通道），按参照流程的经验，整体落地概率我估计 **20%–35%**。

**结论**：43499 从"价值 0 / 环境阻塞"回到 **"值得继续、且第一次具备可收敛的调试条件"**。
它现在是我手上唯一有**完整观测面 + 已证明的执行层 + 明确剩余项**的洞；
98260 仍然卡在页块迁移类型（无用户态解），其余三个仍是 0。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '## 17. 第 14 轮' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted §17')
else:
    print('already')
