p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 15.5 盖章"是否真的落地"——用 `lock` 字段判定（决定性）

之前的 `GLK_POISON`（毒化 `task`）其实在退回 HEAD 后**已无实现**，跑出来是空操作，
结论无效。把两个探针都补回当前表再测：

| 探针 | 毒化字段 | 结果 | 解释 |
|---|---|---|---|
| `GLK_POISON=1` | `waiter->task`（0x30） | 存活 | 链在 `[7]` 因 `RB_EMPTY_NODE()` 直接 return，**从未解引用 task** |
| **`GLK_POISON_LOCK=1`** | **`waiter->lock`（0x38）** | **DIED** | 链在 `[4]` **无条件**读 `waiter->lock` 并 `raw_spin_trylock()` ⇒ 毒值 ⇒ fault |

⇒ **结论 1：fd_set 确实盖到了 waiter 的内核栈**（窗口真实，落在 `0x20..0x40`）。
⇒ **结论 2：`tree_entry`（0x00–0x10）在窗口之外 ⇒ `RB_EMPTY_NODE()` 为真 ⇒
`rt_mutex_dequeue()` 直接返回 ⇒ "擦除→任意写"从未真正发生过。**
⇒ 这与 §15.1 的几何推导完全一致，也与"所有 clean/arm 变体行为古怪"吻合。

### 15.6 因此 43499 只剩一件必须完成的事

**让盖章覆盖 `waiter+0x00..0x10`。** 三条实现路径：

1. **改 `PSELECT_ROUTE_NFDS`**：`core_sys_select()` 只有 `size <= sizeof(stack_fds)/6`
   （即 `nfds <= 256`）时才把位图放在**内核栈**上，超过就 `kmalloc`。
   当前 `nfds = 320` ⇒ 位图在堆上、栈上只剩指针结构；改成 `nfds = 256/255`
   会把 6 组 32 字节的位图搬到栈上，**窗口位置随之改变** ⇒ 有可能覆盖 `0x00..0x10`。
   （同时 `words_per_set` 变成 4，表里 2..12 的编号需要重排。）
2. **改用 `sigreturn`/fpsimd**（参照流程 L3）：`rt_sigreturn` 会把
   `fpsimd_context`（0x220 B）**连续**拷到内核栈缓冲区，窗口可控性最好。
3. 换 `ppoll`/`poll` 等其它带用户缓冲拷贝的 syscall，逐个量窗口。

判据链（每步一次冷重启）：
* `GLK_POISON_LOCK=1` 仍然 **DIED**（证明新几何下盖章依旧落地）；
* `GLK_CLEAN_POISON=1`（毒化 `tree_entry.rb_right`）**必须 DIED**（证明
  `tree_entry` 这次真的被写到 ⇒ 擦除执行）；
* `GLK_ARM_CHILD=1 GLK_TARGET_RAW=dead…` **必须 DIED**（任意目标写成立）；
* `GLK_ARM_CHILD=1 GLK_TARGET_OFF=3b7f4a8` ⇒ `open("/dev/uinput")` 后
  `ioctl(UI_SET_EVBIT)` 从 `0` 变 `-ENOTTY` ⇒ **L2b 落地**；
* 之后按参照流程：fops 假表 → kread/kwrite 台 → HKIP `cap_effective` →
  `setuid(0)` → `cred->security` SID → su 网关。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 15.5 盖章"是否真的落地"' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 15.5/15.6')
else:
    print('already')
