#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §76.5: the kread's side store constrains which addresses are safe to
read, and comm is the safe way to identify a task."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
### 76.5 这个 kread 的副作用：读 A 会**把 T 写到 A+8**

和 §62 那个 `.data` 重定向一样，`!child` 臂是两笔：
`*(T) = V`（把 A 写进 data 槽）+ `*(V+8 | V+0x10) = T`。
这里第二笔落在 **`A+8`**，写进去的是 T（data 槽自己的地址，一个合法内核指针）。
所以选读点时 **`A+8` 必须是"写坏了也无所谓"的地方**：

| 想读 | A | A+8 | 风险 |
|---|---|---|---|
| `pid_max` | `task? 0x3774648` | 下一个 .data 字 | 低（实测无恙） |
| `init_task.tasks.prev` | `0x3774ec0` | `init_task+0x548`（`ptraced` 附近） | 可接受（没人 ptrace init） |
| `task->pid`（0x640） | `task+0x640` | **`task+0x648` = stack_canary** | **危险**（该任务下次函数返回就 panic） |
| `task->comm`（0x830） | `task+0x830` | `task+0x838` = comm[8..12] | **安全**（只改名字） |

⇒ **用 `comm` 认任务**：victim 的 `PR_SET_NAME("ghostleaf_0123456789")`，
读 `task+0x830` 的 4 字节应得 `0x736f6867`（"ghos" 小端），
再读 `+0x834` 得 `0x6661656c`（"leaf"）—— 两读即可确认，且副作用只落在 comm 里。
（这也顺便证明我们的 `task_comm_off = 0x830` 与 nova6 的 `TASK_COMM_OFF 0x830` 一致 ✓）

`pid` 偏移两边的说法不同（我们 profile `0x640` vs nova6 同内核 `0x6a8`），
但**读 pid 会踩 canary**，所以不走 pid；comm 两方都是 0x830，直接用。

### 76.6 下一轮的实现（照这个走，读点全部安全）

```
spawn_victim 之后：
  1. t = kread64(init_task_alias + 0x540) - 0x538        # tasks.prev，一跳到尾
  2. while (kread32(t + 0x830) != 0x736f6867 && --budget) t = kread64(t + 0x540) - 0x538
  3. 命中后用 t 做 L5 两步：*(t + 0x800) = init_cred 别名 → verify → *(t + pid_off) = PAGE_OFFSET
     （pid 那一步照旧用 0x640，写不读，所以不踩 canary）
```

每次 kread = 1 次 attack_write（~20 s、~50% 落地），预算控制在 ~6 次读以内。
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
