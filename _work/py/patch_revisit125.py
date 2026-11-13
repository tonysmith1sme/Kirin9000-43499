p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 12.5 盖章确实生效（日志直接可读）

`pselect route setup` 那行把 fd_set 里的**非零字**打出来了：

```
pselect route setup shift=4 page=ffffff817c5e0000 fake_lock=ffffff817c5e0000 ...
  in0=0 in3=0 out0=0 ex0=0 ex1=0
  ex2=ffffff80036f4980          <- waiter->task = init_task 别名
  ex3=ffffff8003b97700          <- waiter->lock = (ashmem_misc.fops 槽 - 8)
pselect route done calls=1 success=1 status=0 clean=1/1 step=0 errno=0
```

⇒ 我们的印字**确实进了内核的 fd_set 拷贝**（`lock` 与 `task` 两字都在），
`GLK_CLEAN` 的落点是 `ashmem_misc.fops` 槽本身（`0x3b97700 + 8 = 0x3b97708`）✓。

### 12.6 panic 是**偶发**的，不是确定性的

| 形状 | 模式 | 轮数 | 结果 |
|---|---|---|---|
| 旧形状（`pc = target-8`） | Credential | 15 | **无 panic**（`route failed` ×15） |
| 旧形状 | Credential（02:03 那次） | 1 | panic |

同一构建、同一形状，一次 panic 一次 15 轮无事 ⇒ 与项目自己的
`KERNEL-PANIC-01`（"同构建可 PASS/panic/PASS"）一致。**不能再拿单次 panic 当因果。**

### 12.7 唯一还缺的：8 字节写的"落地判据"

* 框架的唯一判据是 `verify_w2_stage`（子进程 uid），它只有在**整条 cred 链**
  （fops 台 → `cap_effective` → `setuid(0)`）都成功时才变 ⇒ 看不到"单次写"；
* 可读目标全被三条约束否掉：写地址恒等于 `lock+8`，所以 `*(u32*)(T-8)`（trylock）、
  `*(u64*)(T+8)`（rb_leftmost）、`*(u64*)(T+0x10)`（owner）必须是 0，
  而 `sysctl_bootid` 的前 8 字节邻居是 `add_input_randomness.last_value`（运行时非 0），
  `netdev_max_backlog` 的 `+8` 是 `ptype_all`（list_head 自指，必非 0）……
* ⇒ 只能用**行为判据**：`T = ashmem_misc.fops`，写完 `open("/dev/ashmem")`，
  看 `file->f_op` 是否变成我们的假表（`read()` 走 `configfs_read`、
  `write()` 走 `configfs_write_bin`），用返回值/errno 区分。这需要给
  `victim_process`/backend 加一个 ~30 行的"fops 探针"，属于 L 级改动，
  按 AGENTS.md 要先写设计再动手。

### 12.8 本轮结论

1. 触发、盖章、擦除形状**全部实测可控且稳定**（最坏 34 轮无 panic）；
2. 写路径的真实性缺一个落地判据，而它必须在**行为层**（fops 台）验证；
3. 参照流程的 L2b→L4→L5→L6 结构与我们现在的形状**完全兼容**（值是指针、
   地址是 `lock+8`、可重复），剩下的是工程：fops 探针 → 假表逐字搭建 →
   读写台 → HKIP 只写 `cap_effective` → `setuid(0)` → 改 `cred->security` SID。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 12.5 盖章确实生效' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 12.5-12.8')
else:
    print('already')
