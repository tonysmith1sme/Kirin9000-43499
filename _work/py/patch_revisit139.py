p = r"work\cve-2026-43499-revisit.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 13.9 候选分批扫描结果：撞在"触发器偶发 panic"上

按"安全窗口 6 个/组"扫 15 个候选（`GLK_CLEAN_POISON` 判据，fault = 有效锚点）：

| 组 | 候选 | 结果 |
|---|---|---|
| 0 | `36f6aa8` `30581e8` `3056498` `30565c0` `30568b8` `30d9ac8` | **存活**（15 次 attempt 无 fault 无 panic）⇒ 6 个都无效（`wait_lock` 非 0） |
| 1 | `3ad8420` `3ad8470` `3ad84b8` `3c3fa60` `3c41150` `3c77e58` | **设备重启** |
| 2 | `3c78590` `32608e0` `305bf98` | **存活** ⇒ 3 个无效 |

二分：`3ad8420+3ad8470` 死、`3ad84b8+3c3fa60` 死、`3c41150+3c77e58` 存活
⇒ 不是单一候选的问题。再做**差分**（同候选、毒值 vs 干净值各一次，
`3ad8470`）：**两次都在路由开始前就死**，日志只有 `HASH` 行。

⇒ 结论：这些死亡发生在 **heap spray / 触发阶段**，不是我们的写。
`sys.boot.reason = kernel_panic,oops:_fatal_exception` ⇒ 真内核 oops，
但**发生在写路径之前**，所以既不是"毒值命中"，也不是"锚点无效"，
而是 §13.7 说的**触发器偶发 panic**——把 `GHOSTLOCK_SPRAY_SCALE` 从 8 调到 2
重编后**仍然照死**，说明不是单纯内存压力。

**所以 43499 现在的位置**：
* 写机制 ✅ 活的（§13.4-A 毒值 fault 已证）；
* 锚点选择 ⚠️ 15 个候选中 9 个明确无效、6 个死因被噪声淹没；
* 唯一的拦路虎 = **触发器偶发 panic + 无观测面**（与 98260 完全同一堵墙）。

### 13.10 要往前走必须先解决观测面

三条路，按成本排序：
1. **拿到 `pstore`/`console`/`last_kmsg` 之一**（例如 `ro.debuggable=1` 的工程机、
   或 `panic_timeout=-1` 让机器停在 panic 现场用 kexec/ramoops 取）；
2. **在 QEMU 里跑同版本 5.10.43 + `CONFIG_HW_FUTEX_PI`**（自编译），
   用 ftrace/dmesg 定位那 1/2 的 panic；
3. **统计法**：同配置跑 20–30 次记存活率，用大样本把噪声压住——但每次要
   一次重启，且信息量只到"某候选是否有效"。
"""

anchor = "\n---\n\n## 8. 上机前的现实状态"
if '### 13.9 候选分批扫描结果' not in s:
    s = s.replace(anchor, add + anchor, 1) if anchor in s else s + add
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 13.9/13.10')
else:
    print('already')
