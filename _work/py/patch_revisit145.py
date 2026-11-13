p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 14.5 锚点空间穷尽：写原语可用，但**没有用户可达的消费者**

把"可用（运行时干净）"与"uid 2000 可触发"两个条件叠起来，逐个核查：

| 可用锚点 | 语义 | 触发方式 | 是否可达 |
|---|---|---|---|
| `36f6aa8` `cpuregs_kobj_type.sysfs_ops` | `struct kobj_type` 的 `sysfs_ops` | 读该 kobject 的 sysfs 属性 | ❌ 本 build 上 `find /sys -name '*cpuregs*'` **为空**（未注册） |
| `3ad8420` `extensions_type.ct_group_ops` | configfs 类型 | 需挂载 configfs | ❌ 需 root |
| `30d9ac8` `functions_type` | configfs/USB gadget 类型 | 同上 | ❌ |
| `3c3fa60` / `3c41150` | platform_driver `.pm` | suspend/resume | ❌ |
| `30581e8` `bpf_map_seq_info` | bpf seq_ops | 需 bpf 权限 | ❌ |

再按语义扩展搜索：

* **`file_operations *` 槽（能直接给 kread/kwrite 台的那类）** 全机只有 **4 个**
  邻域干净，全是华为无线驱动描述符：
  `g_default_{gnss,fm,ir,bfgxdbg}_driver_desc + 0x8`，对应
  `/dev/hwgnss` `(10,39)`、`/dev/hwfm` `(10,38)`、`/dev/hwir` `(10,40)`、
  `/dev/hwbfgdbg` `(10,37)` —— 权限全是 **`0660 system:system`**（bfgdbg 是 `0640 root:system`）
  ⇒ uid 2000 打不开 ❌
* **`sysfs_ops` 槽** 全机只有 1 个（就是 `cpuregs`，见上）❌
* 其余锚点（109 − 这些）都是 `*_ops` 表，覆盖后会被当函数调用，
  而我们能写的值是**数据指针**（且必须是可写地址，因为 `child->__rb_parent_color = pc`
  会写到它）⇒ 即便触发也是"跳到数据页" ⇒ CFI/NX 拒绝 ❌

**因此 43499 在本机的上限被钉死为**：

> 一个**已被证明、可重复**的 8 字节"数据指针写"，但**没有任何 uid 2000 可达的
> 消费点**。不是测量问题、不是形状问题，是锚点空间的结构性缺失。

### 14.6 唯一还没被排除的两个方向（下一轮可选）

1. **放宽邻域约束**：现在要求 `[T-8]/[T+8]/[T+0x10]` 三个位置运行时为 0，
   因为写地址恒等于 `lock+8` 且链会 trylock `lock`、读 `lock+0x10`/`lock+0x18`。
   如果能用**两次写**先把这三个位置清成 0（第一次写必须落在"干净"锚点上），
   就能解锁任意目标——但目前第一次写只能写**指针**、不能写 0
   （`pc=0` 会让 `child->__rb_parent_color = 0` 把 R 染红，重入时必炸）。
2. **换栈/线程几何**：`waiter` 落在哪个线程的内核栈、pselect 的栈帧相对它偏多少，
   由 `waiter_shift` 决定；如果能用另一条 syscall 路径（sigreturn/fpsimd 512B
   连续拷贝，参照流程的 L3）把 `tree_entry` 的三字写得更"干净"，也许能换出
   别的写形状（例如 `!child` 臂的 `pc` 值写到任意 T），从而绕开 `lock+8` 约束。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 14.5 锚点空间穷尽' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 14.5/14.6')
else:
    print('already')
