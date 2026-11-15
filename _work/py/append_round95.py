#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append section 95 (fault root cause + binary corruption) to the master log."""
import io

P = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = '''
## §95 第 95 轮：`+0x1f8` 的真身是 `waiter->lock == 0`；外加一个致命的环境坑

### 95.1 反汇编定位：+0x1f8 = `ldar w8, [x25]`，x25 = `[x27, #0x38]`

用 `_work/py/dump_win.py`（镜像基址 `0xffffffc010000000`，`rt_mutex_adjust_prio_chain`
镜像偏移 `0x1a2c60`）看 `+0x1f8`：

```
+0x01e8  ldr   x25, [x27, #0x38]     ; x25 = waiter->lock
+0x01ec  ldar  w8,  [x20]
+0x01f0  add   w8,  w8, #0x1
+0x01f4  str   w8,  [x20]
+0x01f8  ldar  w8,  [x25]            <== 崩在这里
```

`0x38` 正是华为 waiter 布局里的 `lock` 字段。所以 pstore 里那句
“NULL pointer dereference at virtual address 0000000000000000”
的真实含义是：**盖章后的 `waiter->lock` 是 0**，`lock->wait_lock` 的 `ldar` 撞 NULL。
（`use_id` 计数在 `[x20]` 上先加过，所以能确认已经走到 chain 的 dequeue 之后。）

⇒ 之前所有“链自身 fault”的 panic，都是**盖章没覆盖到 word 9** 这一件事，不是别的。

结论：要么把 `lock` 稳定盖上（`clean_lock_final`/零窗地址），要么让原值留下
（`GLK_NO_LOCK`）。本轮试了 `GLK_NO_LOCK=1` 仍然崩：说明那次运行的 fd_set 窗口
把 word 9 写成了 0（表里跳过 ≠ 不会被盖），需要显式给一个非零 lock。

### 95.2 环境坑：`/data/local/tmp` 里的二进制会**静默损坏**

md5 对比：

```
host  : 913D8C0CFB74738D12A4C51847AAEC1B
device: 36E2E59C866B34F8B62BFA4B36B24492    ← 同一个文件，内容不同
```

损坏的二进制**退出码 0、零输出**，看起来就像“进程静默死亡”。
⇒ §94.5 里“静默死亡 = HKIP SIGKILL / 打错 task”的推断**证据不足**，
那几次很可能是这个坑。凡是 panic 之后 push 的文件都必须 md5 校验再跑。

新增 `_work/dev/run_verified.sh`（`$1=bin $2=md5 $3=runner`）做这件事。

### 95.3 本轮代码

| 开关 | 作用 |
|---|---|
| `GLK_TARGET_CHECK1` | 交换前用**一次** 4 字节读确认 `task->comm == "ghos"`，打错目标就跳过（比 `GLK_L5_VERIFY` 省一笔写） |
| `GLK_NO_PUNCH` | 交换成功后不再 `tkill(SIGUSR1)`（排除“punch 引起的二次 chain”） |

实测：`GLK_NO_PUNCH` 并没有消掉 `+0x1f8` ⇒ punch 不是元凶，元凶见 95.1。
'''

s = io.open(P, encoding='utf-8').read()
assert '## §95' not in s
io.open(P, 'w', encoding='utf-8', newline='\n').write(s.rstrip('\n') + '\n' + TEXT)
print('appended 95')
