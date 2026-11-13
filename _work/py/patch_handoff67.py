p = r"work\HANDOFF-98260.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 6.7 最终实验：MOVABLE 匿名页也接不住（2026-11-14 01:4x）

按 `__rmqueue_smallest()` 的降阶逻辑，order-0 的 MOVABLE 请求在
`free_area[0][MOVABLE]` 与 pcp 都空时，会从 `free_area[1][MOVABLE]` 的**链头**切半，
而我们的块正是 `list_add` 进链头的。于是做了三组真机实验
（`--pre-pressure` / `--spray`，payload 是干净 grid，oracle = boot_id 归零）：

| 实验 | 参数 | 结果 |
|---|---|---|
| A 先预压再丢弃 | 预压 55000 页（220 MB，当时 MemFree 仅 95 MB）+ 丢弃后 4000 页 | 14 个 slab 丢弃、无命中 |
| B 预压更足 | 预压 70000 页（280 MB，MemFree 353 MB）+ 丢弃后 9000 页 | 14 个丢弃、无命中 |
| C 不预压、丢弃后打穿 | 丢弃后一次性 **90000 页（360 MB）** | 14 个丢弃、无命中 |

实验 C 是最强的一次：90,000 次缺页必然耗尽 order-0 库存并触发数万次 order-1+ 切分，
如果块在 MOVABLE 链上，**链头一定被吃到**。

⇒ **块不在 `free_area[1][MOVABLE]`。** 结合“UNMOVABLE 的 order-1 slab 喷洒
（17–171 个新 slab）全部不中”，唯一自洽的解释是：
**这些 posix slab 生在 `MIGRATE_RECLAIMABLE` 标签的 pageblock 里**，
丢弃后回到 `free_area[1][RECLAIMABLE]`，只有 `__GFP_RECLAIMABLE` 的分配看得见。

而用户可达的 order-1 RECLAIMABLE 介质只有 dentry 外部名一类，路径名不能含 `\\0`，
而我们的 payload（`pc=0 / rb_right=0`）必须有 8 个零字节 ⇒ **结构性不可用**。

**98260 的最终判定：逻辑层全通，卡在 pageblock 标签（RECLAIMABLE）上，本机不可调参解决。**

"""

if '6.7 最终实验' not in s:
    s = s.replace('## 7. 下一步', add + '\n---\n\n## 7. 下一步', 1)
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted')
else:
    print('already present')
