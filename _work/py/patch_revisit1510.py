p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 15.10 `!child` 臂（任意目标）实测：两条分支都不可用

`GLK_ARM_CHILD`（`tree = {pc, rb_right=0, rb_left=T}`）按 `pc` 分两种情形，
一共跑了 6 种组合（`GLK_LOCK_ZERO=1`，冷重启协议）：

| `pc` | `parent = pc & ~3` | 目标 T | 结果 | 机制 |
|---|---|---|---|---|
| `0` / `1`（小值） | `NULL` | 非映射（`0xdead…`） | **DIED** | store 执行 ⇒ fault ✓（但无法区分是 store 还是后续走查） |
| `0` / `1` | `NULL` | .data 锚点（`36f6aa8` / `uinput` 槽） | **DIED** | `__rb_change_child` 把 **root 写成 T** ⇒ `rt_mutex_enqueue()` 从 T 走查 ⇒ 真实 .data 的 `+0x08/+0x10` 非零 ⇒ fault |
| 指针（`0x…d2e900`，payload 页或 .bss） | 非 NULL | .data / .bss 窗口 | **DIED** | root 不动（enqueue 干净），但该分支另有解引用 fault，**原因未定位**（无内核日志） |

⇒ **结论：`!child` 臂在本机拿不到"任意地址、任意值"的写**：
`parent == NULL` 时 root 被写成 T，随后的无条件 enqueue 一定会走进 T；
`parent != NULL` 时另有一条未定位的 fault。两条都止于 panic。

### 15.11 现在能确认的写原语（最终形态）

只有 **clean 形状**（`pc=1, rb_right=R, rb_left=0`，`lock = T-8`）是可用的：

* `*(u64*)T = R`（root 写），R 必须是可写地址；
* `T` 必须满足 `[T-8]` 低 4 字节 / `[T+8]` / `[T+0x10]` 运行时全 0；
* 满足该条件的 .data 槽在全机只有 4 个 `file_operations*` 锚点
  （`g_default_{gnss,fm,ir,bfgxdbg}_driver_desc + 8`），对应节点是
  `0660 system` / `0640 root:system`，**uid 2000 打不开**；
* 能打开的 `/dev/uinput`、`/dev/uhid`（`uhid:uhid 0660`，shell 在 `uhid` 组 ✓）
  的 fops 槽前面是 `miscdevice.name` 指针 ⇒ 过不了三零点 ✗。

⇒ **43499 在本机到此为止**：写原语真实、可重复（毒值必 fault、良性值存活），
但没有任何"既满足三零点、又 uid 2000 可触发"的落点。
要继续只有换环境（另一台设备/另一个内核 build），或先拿到内核日志定位
`parent != NULL` 那条未定位的 fault（若它能修好，`!child` 臂会给出真正的任意写）。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 15.10' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 15.10/15.11')
else:
    print('already')
