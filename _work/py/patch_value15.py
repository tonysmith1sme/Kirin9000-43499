p = r"work\cve-value-assessment-nop-an00-v2.md"
s = open(p, encoding='utf-8', newline='').read()

add = """### 1.5 2026-11-14 补充：卡点从“MOVABLE 标签”精确到“RECLAIMABLE 标签”

上一版把原因归为“块回到 `free_area[1][MOVABLE]`，而内核没有 order-1 的 MOVABLE
slab 分配”。本轮用匿名页做了更强的检验（匿名页是 order-0 MOVABLE，pcp 与
`free_area[0]` 空时会从 `free_area[1][MOVABLE]` 链头切半）：

* 丢弃后一次性缺页 **90,000 页（360 MB）**，payload grid 写进每一页 —— **仍无命中**；
* 之前 UNMOVABLE 侧也喷过 17–171 个新 order-1 slab —— **无命中**。

⇒ 块既不在 MOVABLE 链、也不在 UNMOVABLE 链 ⇒ 只能是 **`MIGRATE_RECLAIMABLE`**
标签的 pageblock 出来的（posix slab 从可回收池 steal 的页块）。

而用户可达的 order-1 RECLAIMABLE 介质只有 dentry 外部名一类，路径名不能含 `\\0`，
payload 必有 8 个零字节 ⇒ **结构性不可用**。

⇒ 98260 仍是第一，但**本机同样不可调参解决**；只有换环境（pageblock 未被
RECLAIMABLE 污染的设备 / 重置后冷启动）才有机会。细节见
[HANDOFF-98260.md](HANDOFF-98260.md) §6.7。

---

"""

anchor = "## 2. CVE-2026-64560"
if '1.5 2026-11-14 补充' not in s and anchor in s:
    s = s.replace(anchor, add + anchor, 1)
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted')
else:
    print('skip', '1.5 2026-11-14 补充' in s, anchor in s)
