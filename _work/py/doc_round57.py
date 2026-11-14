"""Append round-57: two more dead ends closed (oops dump availability, pagemap)."""
import io

DOC = r"work/cve-2026-43499-revisit.md"

NEW = """

## 40. 第 57 轮：两条"免泄漏拿可控页"的旁路都关掉了

### 40.1 `X8` 64 字节窗口不可靠

想用 oops 自带的 `X8: 0x...` 内存窗口直接"看" `base+K` 里是什么（我们的 payload 在
cred+0x30/0x38/0x40 有 `0x1ffffffffff`，一看就知道）。实测：`from_kuid_munged` 与
`rt_mutex_*` 这类 fault **并不总是**打印该窗口（本轮两次都没有），所以它不能当判据用。

### 40.2 `/proc/self/pagemap` 不给 PFN

若能读到 PFN，就能直接算出**自己的用户页**在直接映射里的地址（`PAGE_OFFSET + PFN*0x1000`），
那是"内容归我 + 地址可知"最干净的站，根本不需要 KernelSnitch。实测：

```
dd if=/proc/self/pagemap bs=8 skip=1000  count=6 | od -An -tx8  → 全 0
dd if=/proc/self/pagemap bs=8 skip=20000 count=3 | od -An -tx8  → 全 0
```

Android 自 4.0 起对无权限进程把 PFN 位清零，这条路关闭。

### 40.3 台面上还剩什么

| 方案 | 状态 |
|---|---|
| KernelSnitch + skb 回收 | 差"被释放 slab 回到 buddy"这一步（SLUB 时序工程） |
| `/proc/self/pagemap` 算直接映射地址 | ❌ PFN 清零 |
| 镜像符号（`misc.fops` / `modprobe_path`） | ❌ 整幅只读 |
| 就地改真 cred | ❌ 写原语只能写地址，写不出 uid 0 |

结论不变：本机 43499 的上限是"**能把任意进程的 cred 换成任意地址，并让内核按它跑**"；
要跨到 uid 0，只差"一块内容归我、地址可知的内核页"，而现有两条免泄漏旁路都被关掉了。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
