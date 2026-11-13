p = r"work\HANDOFF-98260.md"
s = open(p, encoding='utf-8', newline='').read()

add = """
### 6.8 最后一击：把页块重标、再让 posix 长在重标块里 —— 仍然不中

前几轮的 `--groom 1` 有个结构性错误：它在**本进程**里 `dup2` 扩张 fdtable，
于是那些被整块 steal 并重标过的 order-4/5/6 页块**一直被攥着**，posix 根本拿不到。
本轮加了 `--groom 3`：在**子进程**里扩张、`_exit()` 归还，让释放的高阶块落回
`free_area[N][UNMOVABLE]`，随后的 order-1 prefill 会去切它 ⇒ posix 的 slab 应该
生在被重标成 UNMOVABLE 的页块里 ⇒ 丢弃后回到 `free_area[1][UNMOVABLE]` ⇒
kmalloc-256 喷洒应该吃到。

实测（`--groom 3`，groom2 的 100 MiB order-3 skb 也照跑：

```
groom2: 12800 queued skb objects (100 MiB) to force fallback
groom3: forked fdtable expansion, arrays released (order-4/5/6 -> UNMOVABLE lists)
window prefill[13971..13999] + push[0..28], 14 spaced chunks
stage 0..5  posix 493 -> 479（14 个 slab 丢弃）, kmalloc256 192 -> 201（9 个新 slab）
reaped -- erase fired; boot_id 未变
```

**仍然不中。** 于是把所有方向汇总：

| 尝试 | 侧 | 结果 |
|---|---|---|
| order-1 kmalloc-256/512/1k 喷洒（11–171 个新 slab） | UNMOVABLE | ✗ |
| 匿名页（最大 90,000 页 / 360 MB） | MOVABLE | ✗ |
| skb（order-3）、ptmx（order-3） | UNMOVABLE | ✗ |
| fdtable 重标（本进程攥着 / 子进程归还）、skb 抽干高阶 | UNMOVABLE | ✗ |
| dentry 外部名 | RECLAIMABLE | 结构不可用（不能含 `\\0`） |

⇒ 唯一自洽的结论：这些 posix slab 页块丢弃后落在**用户态根本读不到的迁移类型**上，
最可能是 **`MIGRATE_RECLAIMABLE`** 或 **`MIGRATE_CMA`**（Kirin 手机有 CMA 堆，
slab 从 CMA 页块 steal 时标签会保留 `MIGRATE_CMA`，释放后只有 `dma_alloc_*` 能取）。

**98260 最终判定：五层逻辑（触发 / 泄漏 / 写原语 / 同阶介质 / 丢弃时序）全部实测打通，
唯一不通过的是 buddy 层的迁移类型，本机无用户态可达分配能接住。**
"""

anchor = "\n---\n\n## 7. 下一步"
if '6.8 最后一击' not in s:
    s = s.replace(anchor, add + anchor, 1)
    open(p, 'w', encoding='utf-8', newline='').write(s)
    print('inserted 6.8')
else:
    print('already')
