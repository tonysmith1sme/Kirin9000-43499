p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 15.7 再更正：§15.1 的"窗口固定、tree_entry 不可达"是错的

`core_sys_select()` 的位图**在栈上**（`size = FDS_BYTES(320) = 40` ≤
`sizeof(stack_fds)/6 = 40` ⇒ 走 `stack_fds[32]` 而不是 kmalloc），
三个集合按 `in / out / ex` 连续排列，每个 5 字（40 B）。

用实测锚点 `ex[2] ↔ waiter+0x30` 反推整个映射：

```
stack_fds[i] ↔ waiter + 0x30 - (12 - i) * 8
in  = stack_fds[0..4]   ↔ waiter-0x50 .. -0x30
out = stack_fds[5..9]   ↔ waiter-0x08, +0x00, +0x08, +0x10, +0x18
ex  = stack_fds[10..14] ↔ waiter+0x20 .. +0x40
```

而表里 word 2/3/4 → `global = 4 + word` = 6/7/8 → `out[1]/out[2]/out[3]`
⇒ **恰好是 `tree_entry.rb_parent_color / rb_right / rb_left`（0x00/0x08/0x10）** ✓

⇒ `tree_entry` **一直是正确盖章的**。§15.1/§15.2 的"不可达"结论作废。

### 15.8 三个探针现在完全自洽（这就是最终图景）

| 探针 | 字段 | 结果 | 解释 |
|---|---|---|---|
| `GLK_POISON_LOCK=1` | `lock`（0x38，`ex[3]`） | **DIED** | 链 `[4]` 无条件 trylock ⇒ 盖章真实 |
| `GLK_CLEAN_POISON` | `rb_right`（0x08，`out[2]`） | **DIED** | `!tmp` 臂 `child->__rb_parent_color = pc` 写向 `R=0xdead…` ⇒ **擦除+store 真的执行了** |
| `GLK_POISON=1` | `task`（0x30，`ex[2]`） | 存活 | 干净形状下 `owner == 0` ⇒ `[9]` 直接返回，**永远到不了用 `task` 的 [11]** |

⇒ **43499 的写原语是真的、可重复的**（clean+poison 两次都 DIED 是确定性证据）。

### 15.9 剩下唯一的技术问题：`!child`（任意目标）臂为何会死

`GLK_ARM_CHILD` 参数解析正确（日志：`pc=base+0xE00, target=alias(0x36f6aa8),
lock=0x3d2e808, prio=139`），但无论目标是可写锚点还是非映射地址都 DIED。
按源码该臂是 `rebalance = NULL`、只做
`*(u64*)T = pc` + `__rb_change_child(node, T, P, root)`，不应 fault。

可疑点（按顺序排查，每次一次冷重启）：
1. `pc` 被 `tmp->__rb_parent_color = pc = node->__rb_parent_color` **重新赋值**——
   也就是写入值取的是**节点里已有的值**，而不是我们以为的 `pc`；
   若节点里那一字被 pass1 的某个动作改过，`parent` 就会变成垃圾地址 ⇒ fault；
2. `parent = pc & ~3` 是否真的是 `payload_base+0xE00`（需要在 arm 里把
   实际的 `node->__rb_parent_color` 再打一次日志）；
3. `P->rb_left` 的读取（`__rb_change_child`）是否落在 payload 页之外。

下一步：在 `!child` 分支被走到时打印 `node` 与 `parent` 的实测值（需要在
kernel 侧不可能 ⇒ 改用"把 `pc` 设成一个已知可写页 + 把 `T` 设为该页内偏移"的
自洽实验来隔离），或直接改用**参照流程的 sigreturn/fpsimd 盖章**，
拿 `!child` 之前先用 `clean` 形状把"任意值写固定槽"跑通。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 15.7 再更正' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 15.7-15.9')
else:
    print('already')
