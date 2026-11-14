"""Append round-58: .data is writable -- the "whole image read-only" claim was
wrong; the control experiment proves the arm executes."""
import io

DOC = r"work/cve-2026-43499-revisit.md"

NEW = """

## 41. 第 58 轮：**更正 §22.6/§23.5 ——`.data` 是可写的，L2b 没有死**

### 41.1 静态：RO 保护范围根本没有覆盖 `.data`

`arch/arm64/mm/mmu.c`（本机开源树）里只保护两段：

```c
/* mark_rodata_ro() */
section_size = __end_data_ro_after_init - __start_data_ro_after_init;
update_mapping_prot(__pa_symbol(__start_data_ro_after_init), ..., PAGE_KERNEL_RO);

/* mark_constdata_ro() —— 用 __init_begin 而不是 __end_rodata，
 * 顺带盖住 NOTES / EXCEPTION_TABLE / runtime pgds */
update_mapping_prot(__pa_symbol(__start_rodata), __start_rodata,
                    __init_begin - __start_rodata, PAGE_KERNEL_RO);
```

对应符号（本机 kallsyms）：

| 符号 | 偏移 | 段 |
|---|---|---|
| `__start_data_ro_after_init` | 0x2820000 | — |
| `__end_data_ro_after_init` | 0x2830000 | — |
| `__start_rodata` / `__init_begin` | 0x2830000 / 0x3310000 | rodata 段 [0x2830000, 0x3310000) |
| **`_sdata`** | **0x36d3000** | **`.data` 起点 —— 不在任何 RO 区间** |
| `_edata` / `__bss_start` | 0x3d26808 | `.bss` 起点 |
| `__bss_stop` | 0x438c8d0 | |

`ashmem_misc` = 0x3b976f8（`.data`），其 `fops` 字段 = **0x3b97708**（`.data`）——
正是 §22 里一直使用的默认目标。**它落在可写段。**

### 41.2 动态对照实验（决定性）

同一二进制、同一套环境，只改目标地址：

| 目标 | 地址 | 结果 |
|---|---|---|
| rodata 别名 | `0xffffff8002830500` | `Unable to handle kernel write to read-only memory at ffffff8002830500`，`pc : rb_erase+0x8c` ← 就是我们的 store |
| **`.data` 别名（`pid_max`）** | `0xffffff8003704648` | **没有任何 fault**，`route done` 正常返回 |

⇒ store 确实执行了（对照目标当场炸），而**写 `.data` 成功**。
§22.6 那句“整幅镜像映射只读、`.data`/`.bss`/`empty_zero_page` 全部 write to read-only
memory”**是错的**：当时那些目标要么用了 KASLR slide 之后的**镜像地址**（正确只读），
要么 slide/offset 算错落进了 rodata（§22.2 两次 oops 落在 0x3eeac44、0x3b7f4a8 之外，
本轮 dataw 那次落在 0x...304648 = rodata）。

### 41.3 由此重新打开的三条路

1. **L2b（`ashmem_misc.fops` 站）复活**：`0x3b97708` 可写，参考实现就是用
   `P0_DATA_ALIAS_CONST()`（直接映射别名）写这个字段，把 ashmem 的 fops 指向页内伪造表。
2. **sysctl `data` 指针 → kread**：`struct ctl_table` 的 `entries[]` 在 `.data`；
   把某个 **可读** 的 sysctl（例如 `pid_max`）的 `data` 指针改成一个内核地址，
   再 `cat /proc/sys/kernel/pid_max` 就能读出那 4 字节。我们的写值必须是"可写地址"，
   而 `.data` 自己的符号地址现在也算可写地址，所以能指向 `.data`/`.bss`/堆里的任何位置。
3. **`init_cred` 在 `.data`（0x37048d0）**：它的字段可以被我们直接改，不再需要"页归属"。

### 41.4 立即要做的判定

* 用 `GLK_TARGET_RAW=ffffff8003b97708`（`ashmem_misc.fops` 别名）+ 一个可写页值，
  确认写入成功（不 fault）→ L2b 的**写**这一半就成立；
* 然后把 `ashmem_misc.fops` 指向页内伪造表（需要页归属，回到老问题）**或者**
  指向一个**已存在的**危险 fops（例如 `mem_fops`/`proc_kcore_ops`），
  后者不需要页内内容；
* 以及最省事的：直接测 sysctl-data 指针 → kread，一次冷启即可判定。
"""

with io.open(DOC, "a", encoding="utf-8", newline="\n") as f:
    f.write(NEW)
print("appended", len(NEW))
