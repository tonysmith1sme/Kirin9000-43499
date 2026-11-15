#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Append §85: the store-execution measurement tool, and the silent post-route
death of the exploit process."""
import io
import os

LOG = r'E:\Kirin9000-43499\work\cve-2026-43499-revisit.md'

TEXT = r"""
---

## §85 第 85 轮：写执行率测量工具 + "route 之后进程静默消失"

### 85.1 `GLK_TASK_WTEST` 三态版（2 次写一个样本）

```
写 comm = 0x4142434445464748          (1 次写)
plant comm 作为 kread 目标            (1 次写)
fetch:
    0x45464748 -> STORE EXECUTED
    0x736f6867 -> STORE DID NOT EXECUTE     (comm 还是 "ghos")
    其它(如 4096) -> READ INVALID           (plant 没生效)
```

样本：`b1`/`c1` 两次都在 **comm 这笔写**就 panic（日志停在 `=== L5 wtest: comm store ===`）
⇒ 到目前为止 comm（slab）目标 3/3 都崩，`.data` 目标约 1/3 崩。**目标页类型确实影响崩溃率**，
但 round 73 已经证明 task 目标的 store **能执行**（victim 的 `task->pid` 真的变成 0，
pstore 里看到 `pid:0,cpu4,ghostleaf_01234`），所以不是"永远打不进"。

### 85.2 新现象：route 成功后进程静默消失

v3–v6、y1、z1 六次运行的日志都停在完全相同的位置：

```
[*] pselect route done calls=1 success=1 status=0 clean=1/1 step=0 errno=0
[*] [route] route_done status=0 clean=1 step=0 errno=0 calls=1 success=1
[*] [route] threads joined
[*] [T+5340ms]   PI route done          ← attack_write() 的最后一行
（之后什么都没有：没有 "L5: route verdict"，没有 "child uid"，设备也没有 panic）
```

而源码里 `attack_write()` 之后紧跟着的就是 `pr_info("L5: route verdict ...")`，
所以进程是在 **`attack_write()` 返回前后**没的。

排除的原因：
* **不是 OOM**：冷启后 `MemFree=4.15 GB` 仍然一模一样地消失（§8 里那条 OOM 猜想作废）；
* **不是 kernel panic**：设备没重启，之后还能 `cat` 日志；
* **不是缓冲**：已给 `main()` 加 `setvbuf(stdout, nullptr, _IOLBF, 0)`，行为不变。

第一次抓 logcat 看到的是（时间戳 10:20:22）：

```
F libc : Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x14
         in tid 466 (init), pid 466 (init)
```

崩的是 **init**（不是我们的进程）。这有两种可能：我们的 store 落到了不该落的页、
把 init 的某处打坏（那 init 的 SIGSEGV 只是"我们确实写了"的旁证）；
或者与本次运行无关（panic 重启后的残留）。**下一轮第一件事是抓完整 tombstone 定因。**

### 85.3 下一轮

1. **抓崩溃定因**：`adb logcat -c` → 跑 → `adb logcat -d | grep -A30 'Fatal signal'`，
   看 tid/pid 是不是 `glkM2`，以及 backtrace；
2. 若崩在 `threads joined` 之后的清理（很可能：route 的线程对象/映射区析构），
   就在 `attack_write()` 返回后立刻 `pr_info` + `fflush` 定位，再修析构；
3. 若与我们无关，则回到"用 `GLK_TASK_WTEST` 扫参数提高 store 执行率"。

### 85.4 本轮产物

| 文件 | 内容 |
|---|---|
| `ghostlock-app/src/core/main.cpp` | `setvbuf(stdout, nullptr, _IOLBF, 0)`（日志不再被缓冲吞掉） |
| `ghostlock-app/.../cve_2026_43499_backend.cpp` | `GLK_TASK_WTEST` 三态版（`patch_wtest3.py`） |
| `_work/dev/wtest.sh` / `l5_basic.sh` | 两种跑法 |
| `_work/x_b1.log`、`lb_y1.log`、`lb_z1.log`、`lb_r1.log` | 本轮证据 |
"""

with io.open(LOG, 'a', encoding='utf-8', newline='\n') as fh:
    fh.write(TEXT)

print('appended', len(TEXT), 'chars ->', os.path.getsize(LOG), 'bytes')
