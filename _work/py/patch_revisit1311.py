p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 13.11 关键运维发现：**panic 重启会把设备留在降级状态**

统计三臂（正对照/负对照/候选，各 5 次）的结果全是 `died=5`，看起来像"写路径必死"。
但做了两个对照才发现真相：

| 对照 | 结果 |
|---|---|
| `GLK_NO_STAMP`（完全不盖章）×3（当时的设备状态） | **0/3 存活** |
| 设备上 **2026-10-31 的旧二进制**（早于本轮全部改动） | 也把设备打挂 |
| **一次干净 `adb reboot` 之后**，同一旧二进制 | **SURVIVED** |

⇒ 结论：连续 panic 重启会留下**降级状态**（干净重启才恢复），
在此之前的所有 A/B 都不可信。**协议必须改成：每次死亡后 `adb reboot` 干净重启
再测下一发。** 这也解释了此前"15/15 存活"与"0/5 全死"的自相矛盾。

### 13.12 另外确认的一条：`R` 不能指向 payload 页

正/负对照都死，而两者唯一的差别是写入值（毒值 vs `fake_fops`）⇒ 死因不在毒值。
原因：`R` 同时是"写入值"和"随后 `rt_mutex_enqueue()` 要走查的节点"，
而 `fake_fops` 指向 payload 页，页里 `+0x08/+0x10` 非零 ⇒ 走查踏进垃圾。
⇒ 新增 `GLK_CLEAN_ZEROVAL`：把 `R` 钉在全零 .bss 窗口（子树必为 0，走查立即终止）。
要拿 `fake_fops` 当值，就必须让 payload 页里 `R+0x08 / R+0x10 / R+0x48` 全为 0。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 13.11 关键运维发现' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 13.11/13.12')
else:
    print('already')
