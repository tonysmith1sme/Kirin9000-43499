p = r"work\cve-value-assessment-nop-an00-v2.md"
s = open(p, encoding='utf-8', newline='').read()

old = "| **1** | **CVE-2026-98260** | ✅ 5.7 起，无 5.10 backport | **slab**：`posix_timers_cache`，order-1 | 只剩**页回收最后一环**（buddy 的 free_area/migratetype 选择），逻辑层全部打通 | **高（最接近可用）** | **↑ 从「中（卡死）」上调** |"
new = "| **1** | **CVE-2026-98260** | ✅ 5.7 起，无 5.10 backport | **slab**：`posix_timers_cache`，order-1 | 逻辑层（触发/泄漏/写原语/介质/丢弃时序）全部实测打通；**只差页回收**：块落在 RECLAIMABLE 标签页块，UNMOVABLE 与 MOVABLE 两侧各喷到极限仍不中（§1.5） | **最接近可用，但本机同样卡死** | **↑ 仍是第一（环境性阻塞）** |"

assert old in s, "row not found"
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print('table updated')
